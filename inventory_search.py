"""Explicit, paginated cross-source inventory search (prices expressed in rupees)."""
from typing import List, Optional
from fastapi import Depends, HTTPException, Query
from monthly_inventory import require_access, address_key
from property_capture import hydrate_captures


def criteria_sql(alias, values):
    where, args = [], []
    for field in ('address', 'location', 'floor'):
        value = values.get(field, '').strip()
        if value:
            where.append(f"{alias}.{field} LIKE %s ESCAPE '!'")
            args.append('%' + value.replace('!', '!!').replace('%', '!%').replace('_', '!_') + '%')
    locations = list(dict.fromkeys(value.strip() for value in (values.get('locations') or []) if value.strip()))
    if locations:
        where.append('(' + ' OR '.join(f"{alias}.location LIKE %s ESCAPE '!'" for _ in locations) + ')')
        args.extend('%' + value.replace('!', '!!').replace('%', '!%').replace('_', '!_') + '%' for value in locations)
    for field, operator in (('min_area', '>='), ('max_area', '<=')):
        if values.get(field) is not None:
            area = f"CAST(NULLIF({alias}.area_size,'') AS DECIMAL(18,4))"
            area += f" * CASE UPPER(COALESCE({alias}.area_unit,'YD')) WHEN 'SQFT' THEN 1/9 WHEN 'SQM' THEN 1.1959900463 WHEN 'ACRE' THEN 4840 ELSE 1 END"
            where.append(f"({area}) {operator} %s")
            args.append(values[field])
    return where, args


def register_routes(router, env):
    @router.get('/inventory-search')
    def search(address: str = Query('', max_length=200), location: str = Query('', max_length=200),
               locations: Optional[List[str]] = Query(None), lead_type: str = '',
               floor: str = Query('', max_length=100), min_area: float = Query(None, ge=0),
               max_area: float = Query(None, ge=0), min_price: float = Query(None, ge=0),
               max_price: float = Query(None, ge=0), page: int = Query(1, ge=1),
               user=Depends(env['get_current_user'])):
        require_access(user)
        if lead_type not in ('', 'sale', 'rent'):
            raise HTTPException(422, 'Choose Sale or Rent.')
        values = dict(address=address, location=location, floor=floor, min_area=min_area, max_area=max_area)
        selected_locations = [value.strip() for value in (locations or []) if value.strip()]
        for low, high in ((min_area, max_area), (min_price, max_price)):
            if low is not None and high is not None and low > high:
                raise HTTPException(422, 'Minimum must not exceed maximum.')
        if not lead_type and not selected_locations and not any(value.strip() if isinstance(value, str) else value is not None for value in [*values.values(), min_price, max_price]):
            return {'items': [], 'total': 0, 'page': page, 'has_more': False}
        with env['get_db']() as conn:
            cursor = conn.cursor()
            values['locations'] = selected_locations
            lw, la = criteria_sql('l', values)
            mw, ma = criteria_sql('e', values)
            lw[:0] = ["COALESCE(l.is_deleted,0)=0", "(LOWER(TRIM(l.lead_type)) IN ('seller','builder','owner','landlord','rent','agent') OR LOWER(TRIM(l.source_type))='cold_calling')"]
            mw.insert(0, 'e.is_deleted=0')
            if lead_type:
                # Match the inventory screen's sale/rent classification, including agents in both.
                types = ('seller', 'builder', 'owner', 'agent') if lead_type == 'sale' else ('landlord', 'rent', 'agent')
                lw.append('LOWER(TRIM(l.lead_type)) IN (' + ','.join(['%s'] * len(types)) + ')')
                la.extend(types)
                mw.append('b.category IN (%s,%s)')
                ma.extend(('residential_' + lead_type, 'commercial_' + lead_type))
            # Floor prices take priority. A missing/zero price always survives a price filter.
            factor = "CASE UPPER(COALESCE(l.unit,'CR')) WHEN 'CR' THEN 10000000 WHEN 'L' THEN 100000 WHEN 'LAC' THEN 100000 WHEN 'K' THEN 1000 ELSE 1 END"
            price_low = f"COALESCE(NULLIF((SELECT MIN(p.floor_amount) FROM inventory_floor_pricing p WHERE p.lead_id=l.id AND p.floor_amount>0),0),NULLIF(l.budget_min,0),NULLIF(l.budget_max,0),0)*({factor})"
            price_high = f"COALESCE(NULLIF((SELECT MAX(p.floor_amount) FROM inventory_floor_pricing p WHERE p.lead_id=l.id AND p.floor_amount>0),0),NULLIF(l.budget_max,0),NULLIF(l.budget_min,0),0)*({factor})"
            price_checks, pa = [], []
            if min_price is not None:
                price_checks.append(f'({price_high}) >= %s'); pa.append(min_price)
            if max_price is not None:
                price_checks.append(f'({price_low}) <= %s'); pa.append(max_price)
            if price_checks:
                lw.append(f'(({price_high})<=0 OR (' + ' AND '.join(price_checks) + '))')
                la.extend(pa)
            # Monthly books carry no structured asking price; include them regardless of price bounds.
            union = "SELECT l.id,'inventory' AS source FROM leads l WHERE " + ' AND '.join(lw)
            union += " UNION ALL SELECT e.id,'monthly' AS source FROM monthly_inventory_entries e JOIN monthly_inventory_books b ON b.id=e.book_id WHERE " + ' AND '.join(mw)
            args = la + ma
            cursor.execute('SELECT COUNT(*) AS total FROM (' + union + ') results', args)
            total = cursor.fetchone()['total']
            cursor.execute('SELECT * FROM (' + union + ') results ORDER BY source,id DESC LIMIT 40 OFFSET %s', args + [(page-1)*40])
            selected = list(cursor.fetchall())
            items = {}
            for source in ('inventory', 'monthly'):
                ids = [row['id'] for row in selected if row['source'] == source]
                if not ids:
                    continue
                placeholders = ','.join(['%s'] * len(ids))
                if source == 'inventory':
                    cursor.execute(f'SELECT * FROM leads WHERE id IN ({placeholders})', ids)
                    rows = list(cursor.fetchall())
                    env['attach_current_assignees'](cursor, rows)
                    rows = env['apply_lead_masking_batch'](cursor, rows, user)
                    pricing = env['_get_floor_pricing_map'](cursor, ids)
                    for row in rows:
                        row['floor_pricing'] = pricing.get(row['id'], [])
                else:
                    cursor.execute(f'SELECT e.*,b.book_month,b.category FROM monthly_inventory_entries e JOIN monthly_inventory_books b ON b.id=e.book_id WHERE e.id IN ({placeholders})', ids)
                    rows = list(cursor.fetchall())
                    cursor.execute("SELECT id,address,location FROM leads WHERE COALESCE(is_deleted,0)=0 AND LOWER(TRIM(lead_type)) IN ('seller','builder','owner','landlord','rent','agent') ORDER BY id DESC")
                    matches = {}
                    for lead in cursor.fetchall():
                        key = (address_key(lead.get('address')), address_key(lead.get('location')))
                        if all(key):
                            matches.setdefault(key, lead['id'])
                    for row in rows:
                        row['matching_lead_id'] = matches.get((address_key(row.get('address')), address_key(row.get('location'))))
                hydrate_captures(cursor, rows)
                for row in rows:
                    items[(source, row['id'])] = {'source': source, 'record': row}
            return {'items': [items[(row['source'], row['id'])] for row in selected if (row['source'], row['id']) in items],
                    'total': total, 'page': page, 'has_more': page*40 < total}

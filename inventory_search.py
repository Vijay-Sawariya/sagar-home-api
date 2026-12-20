"""Explicit, paginated cross-source inventory search (prices expressed in rupees)."""
from typing import List, Optional
from datetime import datetime
from zoneinfo import ZoneInfo
from fastapi import Depends, HTTPException, Query
from monthly_inventory import require_access, address_key, listing_identity
from property_capture import hydrate_captures
from inventory_sort import address_order_sql


def criteria_sql(alias, values):
    where, args = [], []
    normalize = lambda column: f"REGEXP_REPLACE(LOWER({search_text_sql(column)}), '[[:space:],.‐‑‒–—−-]+', '')"
    for field in ('name', 'address', 'location', 'floor'):
        value = values.get(field, '').strip()
        if value:
            if field == 'name':
                column = 'name' if alias == 'l' else 'owner_name'
                where.append(f"{search_text_sql(alias + '.' + column)} LIKE {search_text_sql('%s')} ESCAPE '!'")
            elif field == 'address':
                # Use the same separators as property identity matching, on both
                # stored addresses and input, independent of legacy collations.
                where.append(f"{normalize(alias + '.address')} LIKE {normalize('%s')} ESCAPE '!'")
            elif field == 'location':
                where.append(f"{normalize(alias + '.location')} LIKE {normalize('%s')} ESCAPE '!'")
            else:
                where.append(f"{alias}.{field} LIKE %s ESCAPE '!'")
            args.append('%' + value.replace('!', '!!').replace('%', '!%').replace('_', '!_') + '%')
    locations = list(dict.fromkeys(value.strip() for value in (values.get('locations') or []) if value.strip()))
    if locations:
        where.append('(' + ' OR '.join(f"{normalize(alias + '.location')} LIKE {normalize('%s')} ESCAPE '!'" for _ in locations) + ')')
        args.extend('%' + value.replace('!', '!!').replace('%', '!%').replace('_', '!_') + '%' for value in locations)
    for field, operator in (('min_area', '>='), ('max_area', '<=')):
        if values.get(field) is not None:
            area = f"CAST(NULLIF({alias}.area_size,'') AS DECIMAL(18,4))"
            area += f" * CASE UPPER(COALESCE({alias}.area_unit,'YD')) WHEN 'SQFT' THEN 1/9 WHEN 'SQM' THEN 1.1959900463 WHEN 'ACRE' THEN 4840 ELSE 1 END"
            where.append(f"({area}) {operator} %s")
            args.append(values[field])
    return where, args


def available_status_sql(column):
    return f"LOWER(TRIM(COALESCE({column},''))) NOT IN ('sold','already rented','un-available','unavailable','not available','notavailable')"


def search_text_sql(column):
    # Leads and monthly books can use different legacy character sets/collations.
    # Normalize before UNION/REGEXP/window comparisons (including Unicode dashes).
    return f"CONVERT({column} USING utf8mb4) COLLATE utf8mb4_unicode_ci"


def selected_book_month_sql(category):
    # Prefer this calendar month; otherwise use the latest uploaded book month,
    # including advance uploads. Resolve per category before applying search filters.
    return ("SELECT COALESCE(MAX(CASE WHEN pb.book_month = %s THEN pb.book_month END), "
            "MAX(pb.book_month)) FROM monthly_inventory_books pb "
            f"WHERE pb.category={category}")


def property_search_cte(current_month_only=False):
    # Same property identity used for shared GPS/direction captures. Blank identities
    # remain separate rather than collapsing unrelated records.
    key = lambda field: f"REGEXP_REPLACE(LOWER(COALESCE({field},'')), '[[:space:],.‐‑‒–—−-]+', '')"
    # Match local phone numbers with their formatted Indian country-code forms.
    phone_key = "REGEXP_REPLACE(REGEXP_REPLACE(COALESCE(owner_phone,''), '[^0-9]', ''), '^(0091|91|0)([0-9]{10})$', '$2')"
    inventory = "COALESCE(l.is_deleted,0)=0 AND (LOWER(TRIM(l.lead_type)) IN ('seller','builder','owner','landlord','rent','agent') OR LOWER(TRIM(l.source_type))='cold_calling')"
    fields = lambda alias: ','.join(f"{search_text_sql(alias + '.' + field)} AS {field}" for field in
                                      ('address', 'location', 'floor', 'Property_locationUrl', 'building_facing', 'construction_stage'))
    rank_order = (f"CASE WHEN source='monthly' AND book_month = ({selected_book_month_sql('listing_keys.category')}) THEN 0 ELSE 1 END,"
                  if current_month_only else '') + 'priority,book_month DESC,id DESC'
    return f"""WITH property_records AS (
      SELECT l.id,'inventory' AS source,0 AS priority,NULL AS book_month,NULL AS category,{search_text_sql('l.phone')} AS owner_phone,{search_text_sql('l.name')} AS owner_name,{fields('l')} FROM leads l WHERE {inventory}
      UNION ALL
      SELECT e.id,'monthly',1,b.book_month,b.category,{search_text_sql('e.phone')} AS owner_phone,{search_text_sql('e.owner_name')} AS owner_name,{fields('e')}
      FROM monthly_inventory_entries e JOIN monthly_inventory_books b ON b.id=e.book_id WHERE e.is_deleted=0
    ), property_keys AS (
      SELECT *, {phone_key} AS phone_key, CASE WHEN {key('address')}='' OR {key('location')}=''
        THEN CONCAT(source,':',id) ELSE CONCAT({key('address')},CHAR(31),{key('location')}) END AS property_key
      FROM property_records
    ), listing_keys AS (
      SELECT *, CASE WHEN phone_key=''
        THEN CONCAT(source,':',id) ELSE CONCAT(property_key,CHAR(31),phone_key) END AS listing_key
      FROM property_keys
    ), ranked_properties AS (
      SELECT *, ROW_NUMBER() OVER (PARTITION BY listing_key ORDER BY {rank_order}) AS property_rank,
        FIRST_VALUE(Property_locationUrl) OVER (PARTITION BY property_key
          ORDER BY (NULLIF(TRIM(Property_locationUrl),'') IS NULL),priority,book_month DESC,id DESC) AS saved_location,
        FIRST_VALUE(building_facing) OVER (PARTITION BY property_key
          ORDER BY (NULLIF(TRIM(building_facing),'') IS NULL),priority,book_month DESC,id DESC) AS saved_direction,
        FIRST_VALUE(construction_stage) OVER (PARTITION BY property_key
          ORDER BY (NULLIF(TRIM(construction_stage),'') IS NULL),priority,book_month DESC,id DESC) AS saved_construction
      FROM listing_keys
    ) """


def register_routes(router, env):
    @router.get('/inventory-search')
    def search(name: str = Query('', max_length=200), address: str = Query('', max_length=200), location: str = Query('', max_length=200),
               locations: Optional[List[str]] = Query(None), lead_type: str = '', capture_filter: str = '', inventory_status: str = '', inventory_source: str = '',
               floor: str = Query('', max_length=100), min_area: float = Query(None, ge=0),
               max_area: float = Query(None, ge=0), min_price: float = Query(None, ge=0),
               max_price: float = Query(None, ge=0), page: int = Query(1, ge=1),
               user=Depends(env['get_current_user'])):
        require_access(user)
        if lead_type not in ('', 'sale', 'rent'):
            raise HTTPException(422, 'Choose Sale or Rent.')
        if capture_filter not in ('', 'location_missing', 'direction_missing', 'location_captured', 'direction_captured'):
            raise HTTPException(422, 'Choose a valid capture filter.')
        if inventory_status not in ('', 'sold', 'already rented'):
            raise HTTPException(422, 'Choose a valid inventory status.')
        if inventory_source not in ('', 'inventory', 'current_month'):
            raise HTTPException(422, 'Choose a valid inventory source.')
        values = dict(name=name, address=address, location=location, floor=floor, min_area=min_area, max_area=max_area)
        selected_locations = [value.strip() for value in (locations or []) if value.strip()]
        for low, high in ((min_area, max_area), (min_price, max_price)):
            if low is not None and high is not None and low > high:
                raise HTTPException(422, 'Minimum must not exceed maximum.')
        if not inventory_source and not inventory_status and not capture_filter and not lead_type and not selected_locations and not any(value.strip() if isinstance(value, str) else value is not None for value in [*values.values(), min_price, max_price]):
            return {'items': [], 'total': 0, 'page': page, 'has_more': False}
        with env['get_db']() as conn:
            cursor = conn.cursor()
            values['locations'] = selected_locations
            lw, la = criteria_sql('l', values)
            mw, ma = criteria_sql('e', values)
            lw[:0] = ["COALESCE(l.is_deleted,0)=0", "(LOWER(TRIM(l.lead_type)) IN ('seller','builder','owner','landlord','rent','agent') OR LOWER(TRIM(l.source_type))='cold_calling')"]
            mw.insert(0, 'e.is_deleted=0')
            current_month_only = inventory_source == 'current_month'
            cte_args = []
            if inventory_source == 'inventory':
                mw.append('1=0')
            elif current_month_only:
                month = datetime.now(ZoneInfo('Asia/Kolkata')).replace(day=1)
                cte_args = [month.strftime('%Y-%m-%d')]
                lw.append('1=0')
                mw.append(f'b.book_month = ({selected_book_month_sql("b.category")})')
                ma.extend(cte_args)
            if inventory_status:
                lw.append("LOWER(TRIM(COALESCE(l.lead_status,''))) = %s")
                la.append(inventory_status)
                mw.append("LOWER(TRIM(COALESCE(e.inventory_status,''))) = %s")
                ma.append(inventory_status)
            else:
                lw.append(available_status_sql('l.lead_status'))
                mw.append(available_status_sql('e.inventory_status'))
            # Filter after property ranking so an unavailable canonical record
            # cannot reappear through an older duplicate in the other source.
            lw.append("EXISTS (SELECT 1 FROM ranked_properties rp WHERE rp.source='inventory' AND rp.id=l.id AND rp.property_rank=1)")
            mw.append("EXISTS (SELECT 1 FROM ranked_properties rp WHERE rp.source='monthly' AND rp.id=e.id AND rp.property_rank=1)")
            if capture_filter:
                field = 'saved_location' if capture_filter in ('location_missing', 'location_captured') else 'saved_direction'
                condition = 'IS NOT NULL' if capture_filter in ('location_captured', 'direction_captured') else 'IS NULL'
                for conditions, source, alias in ((lw, 'inventory', 'l'), (mw, 'monthly', 'e')):
                    conditions.append(f"EXISTS (SELECT 1 FROM ranked_properties rp WHERE rp.source='{source}' AND rp.id={alias}.id AND NULLIF(TRIM(rp.{field}),'') {condition})")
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
            union = f"SELECT l.id,{search_text_sql('l.address')} AS address,{search_text_sql('l.location')} AS location,'inventory' AS source,(SELECT saved_construction FROM ranked_properties rp WHERE rp.source='inventory' AND rp.id=l.id) AS saved_construction FROM leads l WHERE " + ' AND '.join(lw)
            union += f" UNION ALL SELECT e.id,{search_text_sql('e.address')} AS address,{search_text_sql('e.location')} AS location,'monthly' AS source,(SELECT saved_construction FROM ranked_properties rp WHERE rp.source='monthly' AND rp.id=e.id) AS saved_construction FROM monthly_inventory_entries e JOIN monthly_inventory_books b ON b.id=e.book_id WHERE " + ' AND '.join(mw)
            args = cte_args + la + ma
            cte = property_search_cte(current_month_only)
            cursor.execute(cte + 'SELECT COUNT(*) AS total FROM (' + union + ') results', args)
            total = cursor.fetchone()['total']
            cursor.execute(cte + 'SELECT * FROM (' + union + ') results ORDER BY LOWER(TRIM(location)), ' + address_order_sql('address') + ', source,id DESC LIMIT 40 OFFSET %s', args + [(page-1)*40])
            selected = list(cursor.fetchall())
            saved_construction = {(row['source'], row['id']): row['saved_construction'] for row in selected}
            items = {}
            for source in ('inventory', 'monthly'):
                ids = [row['id'] for row in selected if row['source'] == source]
                if not ids:
                    continue
                placeholders = ','.join(['%s'] * len(ids))
                if source == 'inventory':
                    cursor.execute(f'SELECT l.*,b.company_name AS builder_company_name,u.full_name AS created_by_name FROM leads l LEFT JOIN builders b ON b.id=l.builder_id LEFT JOIN users u ON u.id=l.created_by WHERE l.id IN ({placeholders})', ids)
                    rows = list(cursor.fetchall())
                    env['attach_current_assignees'](cursor, rows)
                    rows = env['apply_lead_masking_batch'](cursor, rows, user)
                    pricing = env['_get_floor_pricing_map'](cursor, ids)
                    for row in rows:
                        row['floor_pricing'] = pricing.get(row['id'], [])
                else:
                    cursor.execute(f'SELECT e.*,b.book_month,b.category FROM monthly_inventory_entries e JOIN monthly_inventory_books b ON b.id=e.book_id WHERE e.id IN ({placeholders})', ids)
                    rows = list(cursor.fetchall())
                    cursor.execute("SELECT id,name,phone,address,location,floor FROM leads WHERE COALESCE(is_deleted,0)=0 AND LOWER(TRIM(lead_type)) IN ('seller','builder','owner','landlord','rent','agent') ORDER BY id DESC")
                    matches = {}
                    for lead in cursor.fetchall():
                        key = listing_identity(lead)
                        if key:
                            matches.setdefault(key, lead['id'])
                    for row in rows:
                        row['matching_lead_id'] = matches.get(listing_identity(row))
                hydrate_captures(cursor, rows)
                for row in rows:
                    construction = saved_construction.get((source, row['id']))
                    if construction and construction.strip():
                        row['construction_stage'] = construction
                    items[(source, row['id'])] = {'source': source, 'record': row}
            return {'items': [items[(row['source'], row['id'])] for row in selected if (row['source'], row['id']) in items],
                    'total': total, 'page': page, 'has_more': page*40 < total}

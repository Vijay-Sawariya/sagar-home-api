"""Availability verification compatible with the web InventoryFreshness service."""
import hashlib
import json
import math
import re
from datetime import datetime, timedelta
from fastapi import Body, Depends, HTTPException
from my_work import IST
from enquiry_management import wire


def php_json(value):
    return json.dumps(value, ensure_ascii=True, separators=(',',':')).replace('/', '\\/')


def ascii_lower(value):
    return str(value or '').translate(str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz'))


def fingerprint(row):
    tokens=sorted(ascii_lower(t.strip()) for t in str(row.get('lead_status') or '').split(',') if t.strip())
    return hashlib.sha256(php_json([tokens,ascii_lower(row.get('floor')).strip(),ascii_lower(row.get('lead_type')).strip(),int(row.get('is_deleted') or 0)]).encode()).hexdigest()


def version(row, check):
    check=check or {}
    return hashlib.sha256(php_json([int(row['id']),fingerprint(row),int(check.get('version') or 0),str(check['confirmed_at']) if check.get('confirmed_at') else None,str(check['next_verification_due']) if check.get('next_verification_due') else None]).encode()).hexdigest()


def blocked(row):
    return bool(row.get('is_deleted') or re.search(r'(^|,)\s*(sold|booked|booking|hold|on hold|un[ -]?available|already rented|rented|closed|closed/lost)\s*(,|$)',str(row.get('lead_status') or ''),re.I))


def state(row,check,today):
    if not check or not check.get('confirmed_at') or not check.get('next_verification_due'):return 'unverified'
    if check.get('status_fingerprint')!=fingerprint(row):return 'changed'
    due=str(check['next_verification_due'])
    return 'stale' if due<today else 'due' if due==today else 'fresh'


def availability_status(row,availability):
    if availability not in ('Available','Unavailable'):raise HTTPException(422,'Choose Available or Unavailable.')
    if availability=='Available' and re.search(r'(^|,)\s*(sold|booked|booking|hold|on hold|already rented|rented|closed|closed/lost)\s*(,|$)',str(row.get('lead_status') or ''),re.I):
        raise HTTPException(422,'Use the existing deal or inventory workflow before reopening sold, booked or held inventory.')
    tokens=[t.strip() for t in str(row.get('lead_status') or '').split(',') if t.strip() and re.sub(r'[\s-]+','',t.lower()) not in ('available','unavailable')]
    return ', '.join(dict.fromkeys([availability]+tokens))


def register_routes(router,env,authorized,access):
    def ready(c):return all(env['_table_exists'](c,t) for t in ('inventory_availability_checks','inventory_availability_history'))
    def matching(lead_id,user,filters=None):
        if filters is None:filters={}
        if not isinstance(filters,dict):raise HTTPException(422,'Choose valid matching filters.')
        args={}
        for name in ('locations','floors'):
            value=filters.get(name)
            if isinstance(value,list) and all(isinstance(v,str) for v in value):value=','.join(value)
            if value is not None and (not isinstance(value,str) or len(value)>2000):raise HTTPException(422,'Choose valid matching filters.')
            args[name]=value or None
        for name in ('area_min','area_max','budget_min','budget_max'):
            value=filters.get(name)
            try:
                number=float(value) if value is not None and value!='' else None
                if number is not None and (not math.isfinite(number) or number<0):raise ValueError()
            except (TypeError,ValueError):raise HTTPException(422,'Choose valid matching ranges.')
            args[name]=number
        return env['get_matching_inventory'](lead_id,**args,current_user=user)['matches']
    def editable(c,row,user,attached=False):
        if not attached:env['attach_current_assignees'](c,[row])
        return env['apply_lead_masking'](dict(row),user.get('role',''),user['id'])['can_view_sensitive'] and not env['should_mask_data'](user.get('role',''),user['id'],row.get('created_by'),row.get('current_assignee_id'))
    def summaries(c,rows,user):
        configured=ready(c);checks={}
        if configured and rows:
            marks=','.join(['%s']*len(rows))
            c.execute(f'SELECT c.*,u.full_name confirmed_name FROM inventory_availability_checks c LEFT JOIN users u ON u.id=c.confirmed_by WHERE c.inventory_id IN ({marks})',[r['id'] for r in rows])
            checks={r['inventory_id']:r for r in c.fetchall()}
        raw_by_id={}
        if rows:
            marks=','.join(['%s']*len(rows))
            c.execute(f'SELECT * FROM leads WHERE id IN ({marks}) AND COALESCE(is_deleted,0)=0',[r['id'] for r in rows])
            raw_rows=list(c.fetchall());env['attach_current_assignees'](c,raw_rows)
            raw_by_id={r['id']:r for r in raw_rows}
        today=datetime.now(IST).date().isoformat();out=[]
        for row in rows:
            check=checks.get(row['id']);item=wire(row)
            # A masked matching response is never sufficient to authorize writes.
            raw=raw_by_id.get(row['id'])
            current=raw or row
            item['availability_info']=dict(state=state(current,check,today),blocked=not raw or blocked(current),inventory_version=version(current,check),can_update=bool(configured and raw and editable(c,raw,user,True)),confirmed_at=str(check['confirmed_at']) if check and check.get('confirmed_at') else None,next_verification_due=str(check['next_verification_due']) if check else None,suggested_due=(datetime.now(IST).date()+timedelta(days=7)).isoformat())
            out.append(item)
        return out
    @router.get('/mobile/my-work/{lead_id}/properties')
    def properties(lead_id:int,user=Depends(authorized)):
        with env['get_db']() as conn:access(conn.cursor(),lead_id,user)
        rows=matching(lead_id,user)
        with env['get_db']() as conn:return {'matches':summaries(conn.cursor(),rows,user)}
    @router.post('/mobile/my-work/{lead_id}/share-check')
    def share_check(lead_id:int,payload:dict=Body(...),user=Depends(authorized)):
        ids=payload.get('property_ids')
        if not isinstance(ids,list) or not 1<=len(ids)<=50 or any(type(i)is not int or i<=0 for i in ids):raise HTTPException(422,'Choose between 1 and 50 properties.')
        with env['get_db']() as conn:access(conn.cursor(),lead_id,user)
        ids=sorted(set(ids))
        rows=matching(lead_id,user,payload.get('filters'));by_id={r['id']:r for r in rows}
        if not set(ids).issubset(by_id):raise HTTPException(409,'A selected property no longer matches. Refresh properties.')
        with env['get_db']() as conn:
            result=summaries(conn.cursor(),[by_id[i] for i in ids],user)
        if any(r['availability_info']['blocked'] for r in result):raise HTTPException(409,'A selected property is unavailable. Refresh properties.')
        return {'warnings':[{'id':r['id'],'state':r['availability_info']['state']} for r in result if r['availability_info']['state']!='fresh']}
    @router.post('/mobile/my-work/{lead_id}/inventory')
    def verify(lead_id:int,payload:dict=Body(...),user=Depends(authorized)):
        inventory_id=payload.get('inventory_id');key=payload.get('request_key','');notes=payload.get('notes','');due=payload.get('next_verification_due','')
        if type(inventory_id)is not int or inventory_id<=0 or not isinstance(key,str) or not re.fullmatch('[a-f0-9]{32}',key):raise HTTPException(422,'Refresh the property before saving.')
        if not isinstance(notes,str) or len(notes.encode())>2000:raise HTTPException(422,'Shorten the availability notes.')
        try:
            date=datetime.strptime(due,'%Y-%m-%d').date();today=datetime.now(IST).date()
            if date.isoformat()!=due or not today<date<=today+timedelta(days=365):raise ValueError()
        except (TypeError,ValueError):raise HTTPException(422,'Choose a verification date from tomorrow to one year ahead.')
        digest=hashlib.sha256(php_json([payload.get('availability'),due,notes.strip(),payload.get('inventory_version','')]).encode()).hexdigest()
        with env['get_db']() as conn:
            c=conn.cursor()
            if not ready(c):raise HTTPException(503,'Apply the web inventory freshness migration before verifying availability.')
            conn.commit();conn.begin()
            try:
                access(c,lead_id,user,True)
                c.execute('SELECT * FROM leads WHERE id=%s AND COALESCE(is_deleted,0)=0 FOR UPDATE',(inventory_id,));row=c.fetchone()
                if not row or str(row.get('lead_type','')).lower().strip() not in ('seller','builder','landlord','owner','agent') or not editable(c,row,user):raise HTTPException(403,'You do not have permission to update this inventory.')
                c.execute('SELECT request_hash FROM inventory_availability_history WHERE inventory_id=%s AND actor_id=%s AND request_key=%s',(inventory_id,user['id'],key));replay=c.fetchone()
                if replay:
                    if replay['request_hash']!=digest:raise HTTPException(409,'This save was already used. Reload availability.')
                    conn.rollback();return {'success':True}
                c.execute('SELECT * FROM inventory_availability_checks WHERE inventory_id=%s FOR UPDATE',(inventory_id,));old=c.fetchone()
                if version(row,old)!=payload.get('inventory_version'):raise HTTPException(409,'Availability changed. Reload properties before saving.')
                previous={'lead_status':row.get('lead_status'),'verification':old};status=availability_status(row,payload.get('availability'));now=datetime.now(IST).replace(tzinfo=None)
                c.execute('UPDATE leads SET lead_status=%s WHERE id=%s',(status,inventory_id));row['lead_status']=status
                c.execute('''INSERT INTO inventory_availability_checks (inventory_id,availability,confirmed_at,confirmed_by,next_verification_due,status_fingerprint,version,notes)
                    VALUES (%s,%s,%s,%s,%s,%s,1,%s) ON DUPLICATE KEY UPDATE availability=VALUES(availability),confirmed_at=VALUES(confirmed_at),confirmed_by=VALUES(confirmed_by),next_verification_due=VALUES(next_verification_due),status_fingerprint=VALUES(status_fingerprint),version=version+1,notes=VALUES(notes)''',(inventory_id,payload['availability'],now,user['id'],due,fingerprint(row),notes.strip()))
                after=dict(availability=payload['availability'],confirmed_at=str(now),confirmed_by=user['id'],next_verification_due=due,notes=notes.strip(),lead_status=status)
                c.execute('INSERT INTO inventory_availability_history (inventory_id,actor_id,request_key,request_hash,previous_json,verification_json,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s)',(inventory_id,user['id'],key,digest,json.dumps(previous,default=str),json.dumps(after),now))
                conn.commit();return {'success':True}
            except Exception:conn.rollback();raise

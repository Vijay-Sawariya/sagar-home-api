"""Mobile adapter for the web My Work visit lifecycle and its shared action records."""
import hashlib
import json
import re
from datetime import datetime
from fastapi import Body, Depends, HTTPException
from my_work import future, IST

OPEN = ('Planned', 'Confirmed')
FEEDBACK = ('Interested','Considering','Not suitable','Not visited')


def transition(status, operation, scheduled, now=None):
    if status not in OPEN:
        raise HTTPException(409, 'This visit is already finished. Plan another visit if needed.')
    choices = {'confirm':'Confirmed','attend':'Attended','cancel':'Cancelled','no_show':'No-show','reschedule':'Planned'}
    if operation not in choices or operation == 'confirm' and status != 'Planned':
        raise HTTPException(422, 'Choose a valid visit action.')
    if operation in ('confirm','attend','no_show') and not scheduled:
        raise HTTPException(422, 'Set a visit date and time first.')
    if operation == 'no_show' and scheduled > (now or datetime.now(IST).replace(tzinfo=None)):
        raise HTTPException(422, 'A no-show can be recorded after the visit start time.')
    return choices[operation]


def register_visit_routes(router, env, authorized, access):
    @router.post('/mobile/my-work/{lead_id}/visit')
    def save(lead_id: int, payload: dict = Body(...), user=Depends(authorized)):
        key, operation, notes = payload.get('request_key',''), payload.get('operation',''), payload.get('notes','')
        if not isinstance(key,str) or not re.fullmatch('[a-f0-9]{32}',key):
            raise HTTPException(422, 'Refresh visits before saving.')
        if not isinstance(notes,str) or len(notes.encode()) > 2000:
            raise HTTPException(422, 'Keep visit notes under 2,000 bytes.')
        digest = hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()
        # Revalidate selected inventory against current matching before entering the write transaction.
        matches = None
        if operation == 'create':
            matches = env['get_matching_inventory'](lead_id, locations=None, floors=None, area_min=None, area_max=None, budget_min=None, budget_max=None, current_user=user)
        with env['get_db']() as conn:
            c = conn.cursor()
            if not all(env['_table_exists'](c,t) for t in ('lms_visit_sessions','lms_visit_properties','lms_visit_events','visit_plan_items')):
                raise HTTPException(503, 'Visit setup is pending. Apply the web My Work visit migration.')
            conn.commit(); conn.begin()
            try:
                access(c,lead_id,user,True)
                c.execute('SELECT id,request_hash FROM lms_visit_sessions WHERE lead_id=%s AND owner_id=%s AND request_key=%s', (lead_id,user['id'],key))
                saved = c.fetchone()
                if saved and operation in ('create','repeat'):
                    if saved['request_hash'] != digest:
                        raise HTTPException(409, 'This save was already used. Refresh visits.')
                    conn.rollback(); return {'success':True,'id':saved['id']}
                visit = None
                if operation != 'create':
                    visit_id = payload.get('visit_id')
                    if visit_id == 0:
                        legacy_ids=payload.get('legacy_ids')
                        if not isinstance(legacy_ids,list) or not 1<=len(legacy_ids)<=20 or any(type(i)is not int or i<=0 for i in legacy_ids):
                            raise HTTPException(422,'Choose a valid earlier plan.')
                        legacy_ids=sorted(set(legacy_ids));marks=','.join(['%s']*len(legacy_ids))
                        c.execute(f'SELECT * FROM visit_plan_items WHERE lead_id=%s AND id IN ({marks}) ORDER BY sequence,id FOR UPDATE',[lead_id]+legacy_ids)
                        earlier=list(c.fetchall())
                        if len(earlier)!=len(legacy_ids) or len({r['visit_time'] for r in earlier})!=1:
                            raise HTTPException(409,'This earlier plan changed. Refresh visits.')
                        date=earlier[0]['visit_time'];ids=sorted({r['property_lead_id'] for r in earlier})
                        marks=','.join(['%s']*len(ids))
                        c.execute(f'SELECT id,location,floor FROM leads WHERE id IN ({marks}) ORDER BY id FOR UPDATE',ids)
                        properties={r['id']:r for r in c.fetchall()}
                        if len(properties)!=len(ids) or lead_id in ids:raise HTTPException(409,'A property in this earlier plan is missing.')
                        plan_key=hashlib.sha256(f"{lead_id}|{date or 'unscheduled'}|{','.join(map(str,ids))}".encode()).hexdigest()
                        marks=','.join(['%s']*len(legacy_ids))
                        c.execute(f'SELECT v.id FROM lms_visit_sessions v JOIN lms_visit_properties p ON p.visit_id=v.id WHERE v.lead_id=%s AND p.legacy_plan_id IN ({marks}) GROUP BY v.id HAVING COUNT(DISTINCT p.legacy_plan_id)=%s ORDER BY v.id DESC LIMIT 1',[lead_id]+legacy_ids+[len(legacy_ids)])
                        existing=c.fetchone()
                        if not existing:
                            c.execute('SELECT id FROM lms_visit_sessions WHERE plan_key=%s',(plan_key,));existing=c.fetchone()
                        if existing:
                            visit_id=existing['id']
                        else:
                            owner=user['id'];action_id=None
                            if date:
                                c.execute("SELECT id,user_id FROM actions WHERE lead_id=%s AND action_type='Site Visit' AND status IN ('Pending','Missed') AND due_date=%s AND due_time=%s AND description=%s AND title LIKE 'Visit with %%'",(lead_id,date.date(),date.strftime('%H:%M:%S'),'Properties: '+', '.join(str(r['property_lead_id']) for r in earlier)))
                                reminders=list(c.fetchall())
                                if len(reminders)==1:owner=reminders[0]['user_id'];action_id=reminders[0]['id']
                            legacy_key=hashlib.sha256(f"legacy|{lead_id}|{','.join(map(str,legacy_ids))}".encode()).hexdigest()[:32]
                            c.execute('INSERT INTO lms_visit_sessions (lead_id,owner_id,scheduled_at,request_key,request_hash,plan_key,action_id) VALUES (%s,%s,%s,%s,%s,%s,%s)',(lead_id,owner,date,legacy_key,hashlib.sha256(legacy_key.encode()).hexdigest(),plan_key,action_id))
                            visit_id=c.lastrowid
                        for old in earlier:
                            prop=properties[old['property_lead_id']];label=' · '.join(str(prop.get(k) or '') for k in ('location','floor')).strip(' ·') or f"Property #{prop['id']}"
                            c.execute('INSERT IGNORE INTO lms_visit_properties (visit_id,property_lead_id,property_label,legacy_plan_id) VALUES (%s,%s,%s,%s)',(visit_id,prop['id'],label[:250],old['id']))
                    if type(visit_id) is not int or visit_id <= 0:
                        raise HTTPException(422, 'Choose a visit.')
                    c.execute('SELECT * FROM lms_visit_sessions WHERE id=%s AND lead_id=%s FOR UPDATE', (visit_id,lead_id))
                    visit = c.fetchone()
                    if not visit:
                        raise HTTPException(404, 'Visit not found for this customer.')
                    c.execute('SELECT request_hash FROM lms_visit_events WHERE visit_id=%s AND request_key=%s', (visit_id,key))
                    replay = c.fetchone()
                    if replay:
                        if replay['request_hash'] != digest:
                            raise HTTPException(409, 'This save was already used. Refresh visits.')
                        conn.rollback(); return {'success':True,'id':visit_id}
                    if type(payload.get('version')) is not int or payload['version'] != visit['version']:
                        raise HTTPException(409, 'Someone updated this visit. Refresh before saving.')
                def action(visit_id,date,title,kind='Site Visit'):
                    c.execute("""INSERT INTO actions (lead_id,user_id,assigned_to,entity_type,entity_id,title,description,action_type,priority,status,due_date,due_time,notification_frequency)
                        VALUES (%s,%s,%s,'visit_session',%s,%s,%s,%s,'High','Pending',%s,%s,'daily')""", (lead_id,user['id'],user['id'],visit_id,title,notes,kind,date.date(),date.strftime('%H:%M:%S')))
                    return c.lastrowid
                if operation in ('create','repeat'):
                    date = future(payload.get('visit_at'))
                    if not date:
                        raise HTTPException(422, 'Choose a future visit date and time.')
                    ids = payload.get('property_ids')
                    if operation == 'repeat':
                        if visit['status'] not in ('Attended','Cancelled','No-show'):
                            raise HTTPException(409, 'Finish this visit before planning another.')
                        c.execute('SELECT property_lead_id FROM lms_visit_properties WHERE visit_id=%s', (visit['id'],))
                        ids = [r['property_lead_id'] for r in c.fetchall()]
                    if not isinstance(ids,list) or not 1 <= len(ids) <= 20 or any(type(i) is not int or i <= 0 for i in ids):
                        raise HTTPException(422, 'Choose between 1 and 20 valid properties.')
                    ids = sorted(set(ids))
                    if matches is not None and not set(ids).issubset({r['id'] for r in matches['matches']}):
                        raise HTTPException(409, 'A property no longer matches. Refresh matching properties.')
                    marks = ','.join(['%s']*len(ids))
                    c.execute(f'SELECT id,location,floor,lead_type,lead_status,is_deleted FROM leads WHERE id IN ({marks}) ORDER BY id FOR UPDATE',ids)
                    properties = list(c.fetchall())
                    if len(properties) != len(ids) or any(r['is_deleted'] or r['id']==lead_id or str(r['lead_type']).lower().strip() not in ('seller','landlord','owner','builder','agent') or re.search(r'(^|,)\s*(sold|hold|on hold|un[ -]?available|already rented|rented|closed/lost)\s*(,|$)',r.get('lead_status') or '',re.I) for r in properties):
                        raise HTTPException(409, 'A selected property is no longer available.')
                    plan_key = hashlib.sha256(f"{lead_id}|{date}|{','.join(map(str,ids))}".encode()).hexdigest()
                    c.execute('SELECT id FROM lms_visit_sessions WHERE plan_key=%s', (plan_key,))
                    if c.fetchone():
                        raise HTTPException(409, 'These properties already have a visit at that time.')
                    c.execute('INSERT INTO lms_visit_sessions (lead_id,owner_id,scheduled_at,request_key,request_hash,plan_key) VALUES (%s,%s,%s,%s,%s,%s)', (lead_id,user['id'],date,key,digest,plan_key))
                    visit_id = c.lastrowid
                    for prop in properties:
                        if env['_table_exists'](c,'preferred_leads'):
                            c.execute('SELECT id FROM preferred_leads WHERE lead_id=%s AND matching_lead_id=%s', (lead_id,prop['id']))
                            if not c.fetchone():
                                c.execute("INSERT INTO preferred_leads (lead_id,matching_lead_id,reaction) VALUES (%s,%s,'')", (lead_id,prop['id']))
                        c.execute('SELECT id FROM visit_plan_items WHERE lead_id=%s AND property_lead_id=%s ORDER BY id LIMIT 1', (lead_id,prop['id']))
                        legacy = c.fetchone()
                        if legacy:
                            legacy_id = legacy['id']; c.execute('UPDATE visit_plan_items SET visit_time=%s WHERE id=%s', (date,legacy_id))
                        else:
                            c.execute('SELECT COALESCE(MAX(sequence),0)+1 n FROM visit_plan_items WHERE lead_id=%s',(lead_id,))
                            sequence = c.fetchone()['n']
                            c.execute("INSERT INTO visit_plan_items (lead_id,property_lead_id,sequence,notes,visit_time) VALUES (%s,%s,%s,'Planned from My Work',%s)", (lead_id,prop['id'],sequence,date)); legacy_id=c.lastrowid
                        label = ' · '.join(str(prop.get(k) or '') for k in ('location','floor')).strip(' ·') or f"Property #{prop['id']}"
                        c.execute('INSERT INTO lms_visit_properties (visit_id,property_lead_id,property_label,legacy_plan_id) VALUES (%s,%s,%s,%s)', (visit_id,prop['id'],label[:250],legacy_id))
                    action_id = action(visit_id,date,'Property visit')
                    c.execute('UPDATE lms_visit_sessions SET action_id=%s WHERE id=%s',(action_id,visit_id))
                    previous, status = None, 'Planned'
                else:
                    visit_id, previous = visit['id'],visit['status']
                    status = previous
                    if operation == 'feedback':
                        values = payload.get('feedback')
                        if previous != 'Attended' or not isinstance(values,list) or not 1 <= len(values) <= 20:
                            raise HTTPException(422, 'Choose property feedback for an attended visit.')
                        c.execute('SELECT property_lead_id FROM lms_visit_properties WHERE visit_id=%s', (visit_id,))
                        allowed = {r['property_lead_id'] for r in c.fetchall()}; seen=set()
                        for value in values:
                            if not isinstance(value,dict) or type(value.get('property_id')) is not int or value.get('property_id') not in allowed or value.get('property_id') in seen or value.get('feedback') not in FEEDBACK:
                                raise HTTPException(422, 'Choose valid feedback for properties in this visit.')
                            seen.add(value['property_id'])
                            c.execute('UPDATE lms_visit_properties SET feedback=%s,feedback_notes=%s,feedback_by=%s,feedback_at=NOW() WHERE visit_id=%s AND property_lead_id=%s', (value['feedback'],notes,user['id'],visit_id,value['property_id']))
                    else:
                        status = transition(previous,operation,visit['scheduled_at'])
                        if operation in ('cancel','no_show') and not notes.strip():
                            raise HTTPException(422, 'Add a reason for the cancellation or no-show.')
                        if operation == 'reschedule':
                            date = future(payload.get('visit_at'))
                            if not date: raise HTTPException(422, 'Choose a future visit date and time.')
                            c.execute('SELECT property_lead_id FROM lms_visit_properties WHERE visit_id=%s ORDER BY property_lead_id',(visit_id,))
                            ids=[r['property_lead_id'] for r in c.fetchall()]
                            plan_key=hashlib.sha256(f"{lead_id}|{date}|{','.join(map(str,ids))}".encode()).hexdigest()
                            c.execute('SELECT id FROM lms_visit_sessions WHERE plan_key=%s AND id<>%s',(plan_key,visit_id))
                            if c.fetchone(): raise HTTPException(409, 'These properties already have a visit at that time.')
                            c.execute('UPDATE lms_visit_sessions SET scheduled_at=%s,plan_key=%s,confirmed_at=NULL WHERE id=%s',(date,plan_key,visit_id))
                            c.execute("SELECT id FROM actions WHERE id=%s AND lead_id=%s AND status IN ('Pending','Missed') FOR UPDATE",(visit['action_id'],lead_id))
                            if c.fetchone():
                                c.execute("UPDATE actions SET due_date=%s,due_time=%s,status='Pending',is_notified=0,notification_last_at=NULL,assigned_notification_last_at=NULL WHERE id=%s",(date.date(),date.strftime('%H:%M:%S'),visit['action_id']))
                            else:
                                action_id=action(visit_id,date,'Property visit')
                                c.execute('UPDATE lms_visit_sessions SET action_id=%s,owner_id=%s WHERE id=%s',(action_id,user['id'],visit_id))
                            c.execute('UPDATE visit_plan_items i JOIN lms_visit_properties p ON p.legacy_plan_id=i.id SET i.visit_time=%s WHERE p.visit_id=%s AND i.lead_id=%s AND i.visit_time <=> %s',(date,visit_id,lead_id,visit['scheduled_at']))
                        field={'confirm':'confirmed_at','attend':'attended_at','cancel':'cancelled_at','no_show':'no_show_at'}.get(operation)
                        if field: c.execute(f'UPDATE lms_visit_sessions SET {field}=NOW() WHERE id=%s',(visit_id,))
                        if operation in ('cancel','no_show'): c.execute('UPDATE lms_visit_sessions SET reason=%s WHERE id=%s',(notes,visit_id))
                        if status not in OPEN:
                            if visit['action_id']:
                                c.execute("UPDATE actions SET status=%s,outcome=%s,completed_at=NOW(),notification_frequency='off',is_notified=1 WHERE id=%s AND lead_id=%s AND status IN ('Pending','Missed','Snoozed','Up Coming')",('Completed' if status=='Attended' else 'Dismissed',status,visit['action_id'],lead_id))
                            finished=hashlib.sha256(f"finished|{visit_id}|{visit['plan_key']}".encode()).hexdigest()
                            c.execute('UPDATE lms_visit_sessions SET plan_key=%s WHERE id=%s',(finished,visit_id))
                    if payload.get('followup_at'):
                        if status in OPEN: raise HTTPException(422, 'Schedule follow-ups after a visit outcome.')
                        action(visit_id,future(payload['followup_at']),'Follow up after visit','Call')
                    c.execute('UPDATE lms_visit_sessions SET status=%s,version=version+1 WHERE id=%s',(status,visit_id))
                details={'notes':notes}
                if operation in ('create','repeat'):details['properties']=ids
                if operation=='reschedule':details.update(previous_time=str(visit['scheduled_at']) if visit['scheduled_at'] else None,visit_at=str(date))
                if operation=='feedback':details['feedback']={str(v['property_id']):{'feedback':v['feedback'],'notes':notes} for v in payload['feedback']}
                if payload.get('followup_at'):details['followup_at']=payload['followup_at']
                c.execute('INSERT INTO lms_visit_events (visit_id,actor_id,event_type,from_status,to_status,details,request_key,request_hash) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)', (visit_id,user['id'],'planned' if operation in ('create','repeat') else operation,previous,status,json.dumps(details),key,digest))
                conn.commit()
                return {'success':True,'id':visit_id}
            except Exception:
                conn.rollback(); raise

"""Personal My Work queues and call outcomes over the shared web LMS records."""
import hashlib
import json
import re
import secrets
from datetime import datetime
from zoneinfo import ZoneInfo
from fastapi import Body, Depends, HTTPException
from enquiry_management import wire

IST = ZoneInfo('Asia/Kolkata')
OUTCOMES = ('Interested', 'Call Later', 'No Answer', 'Not Interested')


def future(value):
    if value is None or value == '':
        return None
    if not isinstance(value, str):
        raise HTTPException(422, 'Choose a future date and time (Asia/Kolkata).')
    try:
        date = datetime.strptime(value, '%Y-%m-%dT%H:%M').replace(tzinfo=IST)
        if date.strftime('%Y-%m-%dT%H:%M') != value or date <= datetime.now(IST):
            raise ValueError()
        return date.replace(tzinfo=None)
    except (ValueError, TypeError):
        raise HTTPException(422, 'Choose a future date and time (Asia/Kolkata).')


def connect(row):
    row = dict(row)
    row['next_due_source'] = 'Follow-up'
    for field, label in (('visit_due', 'Visit'), ('sales_due', 'Opportunity')):
        if row.get(field) and (not row.get('next_due') or str(row[field]) < str(row['next_due'])):
            row['next_due'], row['next_due_source'] = row[field], label
    return wire(row)


def register_routes(router, env):
    get_db, get_user = env['get_db'], env['get_current_user']
    table, columns = env['_table_exists'], env['_table_columns']

    def authorized(user=Depends(get_user)):
        with get_db() as conn:
            c = conn.cursor()
            if table(c, 'user_mobile_feature_flags') and not env['get_user_mobile_feature_flag_values'](c, user['id']).get('daily_workbench', True):
                raise HTTPException(403, 'My Work access is disabled for your account.')
        return user

    def sales_enabled(c,user):
        if not table(c,'sales_opportunities'):
            return False
        if not table(c,'user_feature_flags'):
            return True
        c.execute("SELECT feature_key,is_enabled FROM user_feature_flags WHERE user_id=%s AND feature_key IN ('professional_closer','__default__')", (user['id'],))
        flags={r['feature_key']:bool(r['is_enabled']) for r in c.fetchall()}
        return flags.get('professional_closer',flags.get('__default__',True))

    def personal(c, user):
        ownership, args = ['l.created_by=%s'], [user['id']]
        if 'assigned_to' in columns(c, 'leads'):
            ownership.append('l.assigned_to=%s'); args.append(user['id'])
        if table(c, 'lead_assignments'):
            ownership.append('(SELECT la.user_id FROM lead_assignments la WHERE la.lead_id=l.id ORDER BY la.assigned_at DESC,la.user_id DESC LIMIT 1)=%s')
            args.append(user['id'])
        return "COALESCE(l.is_deleted,0)=0 AND LOWER(TRIM(l.lead_type)) IN ('buyer','tenant','rent') AND (" + ' OR '.join(ownership) + ')', args

    def allowed(c, rows, user):
        env['attach_current_assignees'](c, rows)
        return [row for row in rows if env['apply_lead_masking'](row, user.get('role',''), user['id'])['can_view_sensitive']]

    def lead(c, lead_id, user, lock=False):
        where, args = personal(c, user)
        c.execute(f'SELECT l.* FROM leads l WHERE l.id=%s AND {where}' + (' FOR UPDATE' if lock else ''), [lead_id] + args)
        rows = list(c.fetchall())
        if not rows or not allowed(c, rows, user):
            raise HTTPException(403, 'This lead is no longer available to you. Refresh My Work.')
        return rows[0]

    @router.get('/mobile/my-work')
    def queue(user=Depends(authorized)):
        with get_db() as conn:
            c = conn.cursor()
            where, args = personal(c, user)
            visits = table(c, 'lms_visit_sessions')
            include_sales = sales_enabled(c,user)
            visit_due = "(SELECT MIN(v.scheduled_at) FROM lms_visit_sessions v WHERE v.lead_id=l.id AND v.owner_id=%s AND v.status IN ('Planned','Confirmed'))" if visits else 'NULL'
            sales_due = "(SELECT MIN(o.next_action_at) FROM sales_opportunities o WHERE o.lead_id=l.id AND o.owner_id=%s AND o.stage NOT IN ('Booked','Lost'))" if include_sales else 'NULL'
            today = datetime.now(IST).date().isoformat()
            visit_today = " OR EXISTS(SELECT 1 FROM lms_visit_sessions v WHERE v.lead_id=l.id AND v.owner_id=%s AND v.status IN ('Planned','Confirmed') AND DATE(v.scheduled_at)=%s)" if visits else ''
            params = ([user['id']] if visits else []) + ([user['id']] if include_sales else [])
            params += [user['id'], user['id'], today] + ([user['id'], today] if visits else []) + args
            c.execute(f'''SELECT l.*, {visit_due} visit_due, {sales_due} sales_due,
                EXISTS(SELECT 1 FROM actions a WHERE a.lead_id=l.id AND a.status='Completed') has_contact,
                (SELECT MIN(TIMESTAMP(a.due_date,COALESCE(a.due_time,'00:00:00'))) FROM actions a
                 WHERE a.lead_id=l.id AND a.user_id=%s AND a.status IN ('Pending','Missed')) next_due,
                (EXISTS(SELECT 1 FROM actions a WHERE a.lead_id=l.id AND a.user_id=%s AND a.action_type='Site Visit'
                 AND a.status IN ('Pending','Missed') AND a.due_date=%s){visit_today}) visit_today
                FROM leads l WHERE {where}''', params)
            rows = [connect(row) for row in allowed(c, list(c.fetchall()), user)]
            fields = ('id','name','phone','location','lead_type','lead_status','created_at','budget_min','budget_max','unit','floor','has_contact','next_due','next_due_source','visit_today')
            rows = [{k: r.get(k) for k in fields} for r in rows]
            rows.sort(key=lambda r: (str(r.get('created_at') or ''), int(r['id'])), reverse=True)
            rows.sort(key=lambda r: str(r['next_due'] or '9999'))
            return {'rows': rows, 'today': today}

    @router.get('/mobile/my-work/{lead_id}')
    def detail(lead_id: int, user=Depends(authorized)):
        with get_db() as conn:
            c = conn.cursor(); row = lead(c, lead_id, user)
            c.execute("SELECT id,title,description,outcome,status,action_type,due_date,due_time FROM actions WHERE lead_id=%s AND user_id=%s ORDER BY id DESC LIMIT 100", (lead_id,user['id']))
            history = [wire(r) for r in c.fetchall()]
            c.execute("SELECT id,title,action_type,due_date,due_time FROM actions WHERE lead_id=%s AND user_id=%s AND action_type<>'Site Visit' AND status IN ('Pending','Missed') ORDER BY due_date,due_time LIMIT 30", (lead_id,user['id']))
            tasks = [wire(r) for r in c.fetchall()]
            visits = []
            if all(table(c,t) for t in ('lms_visit_sessions','lms_visit_properties','lms_visit_events','visit_plan_items')):
                c.execute('SELECT id,owner_id,scheduled_at,status,version,reason FROM lms_visit_sessions WHERE lead_id=%s ORDER BY scheduled_at DESC,id DESC', (lead_id,))
                visits = [wire(r) for r in c.fetchall()]
                for visit in visits:
                    c.execute('SELECT property_lead_id,property_label,feedback,feedback_notes FROM lms_visit_properties WHERE visit_id=%s ORDER BY id', (visit['id'],))
                    visit['properties'] = list(c.fetchall())
                    c.execute('SELECT e.id,e.event_type,e.details,e.created_at,u.full_name actor FROM lms_visit_events e LEFT JOIN users u ON u.id=e.actor_id WHERE e.visit_id=%s ORDER BY e.id DESC LIMIT 30', (visit['id'],))
                    visit['events'] = [wire(r) for r in c.fetchall()]
                c.execute('SELECT i.id,i.property_lead_id,i.visit_time,l.location,l.floor FROM visit_plan_items i LEFT JOIN leads l ON l.id=i.property_lead_id WHERE i.lead_id=%s AND NOT EXISTS(SELECT 1 FROM lms_visit_properties p JOIN lms_visit_sessions v ON v.id=p.visit_id WHERE p.legacy_plan_id=i.id AND v.lead_id=i.lead_id) ORDER BY i.visit_time,i.sequence,i.id', (lead_id,))
                groups={}
                for earlier in c.fetchall():
                    key=str(earlier['visit_time'] or 'unscheduled')
                    group=groups.setdefault(key,dict(id=0,version=1,scheduled_at=str(earlier['visit_time']) if earlier['visit_time'] else None,status='Planned',reason='',legacy_ids=[],properties=[],events=[]))
                    group['legacy_ids'].append(earlier['id'])
                    group['properties'].append(dict(property_lead_id=earlier['property_lead_id'],property_label=' · '.join(str(earlier.get(k) or '') for k in ('location','floor')).strip(' ·') or f"Property #{earlier['property_lead_id']}",feedback=''))
                visits.extend(groups.values())
            include_sales=sales_enabled(c,user) and str(row.get('lead_type','')).lower().strip()=='buyer'
            opportunities=[]
            if include_sales:
                c.execute("SELECT o.id,o.stage,o.next_action,o.next_action_at,i.location property_location,i.floor property_floor,u.full_name owner_name FROM sales_opportunities o LEFT JOIN leads i ON i.id=o.inventory_id LEFT JOIN users u ON u.id=o.owner_id WHERE o.lead_id=%s ORDER BY (o.stage IN ('Booked','Lost')),(o.next_action_at IS NULL),o.next_action_at,o.updated_at DESC,o.id DESC LIMIT 30",(lead_id,))
                opportunities=[wire(r) for r in c.fetchall()]
            timeline = []
            if table(c, 'activity_timeline'):
                c.execute('SELECT t.id,t.event_title,t.event_body,t.created_at,u.full_name created_by_name FROM activity_timeline t LEFT JOIN users u ON u.id=t.created_by WHERE t.lead_id=%s ORDER BY t.created_at DESC,t.id DESC LIMIT 30', (lead_id,))
                timeline = [wire(r) for r in c.fetchall()]
            source_enquiries = []
            flags = env['get_user_mobile_feature_flag_values'](c,user['id']) if table(c,'user_mobile_feature_flags') else {}
            if flags.get('enquiry_management',True) and table(c,'sheet_enquiries'):
                from enquiry_management import scope
                where, args = scope(user)
                c.execute(f'SELECT e.* FROM sheet_enquiries e WHERE e.main_lead_id=%s AND {where} ORDER BY e.id DESC LIMIT 20', [lead_id]+args)
                source_enquiries = [wire(r) for r in c.fetchall()]
            return {'lead': wire(row), 'tasks': tasks, 'history': history, 'timeline': timeline,
                    'source_enquiries': source_enquiries, 'visits': visits, 'sales_enabled': include_sales, 'opportunities': opportunities, 'request_key': secrets.token_hex(16)}

    @router.post('/mobile/my-work/{lead_id}/outcome')
    def outcome(lead_id: int, payload: dict = Body(...), user=Depends(authorized)):
        value, notes = payload.get('outcome'), payload.get('notes','')
        if value not in OUTCOMES or not isinstance(notes,str) or len(notes.encode()) > 4000:
            raise HTTPException(422, 'Choose a call outcome and keep notes under 4,000 bytes.')
        due = future(payload.get('followup_at'))
        key = payload.get('request_key','')
        if not isinstance(key,str) or not re.fullmatch('[a-f0-9]{32}', key):
            raise HTTPException(422, 'Refresh the call before saving.')
        task_id = payload.get('task_id') or None
        if task_id is not None and (type(task_id) is not int or task_id <= 0):
            raise HTTPException(422, 'Choose a valid pending task.')
        digest = hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()
        with get_db() as conn:
            c = conn.cursor()
            c.execute('''CREATE TABLE IF NOT EXISTS mobile_my_work_requests (
                user_id INT NOT NULL, lead_id INT NOT NULL, request_key CHAR(32) NOT NULL,
                request_hash CHAR(64) NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (user_id,lead_id,request_key)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4''')
            conn.commit(); conn.begin()
            try:
                row = lead(c, lead_id, user, True)
                c.execute('SELECT request_hash FROM mobile_my_work_requests WHERE user_id=%s AND lead_id=%s AND request_key=%s', (user['id'],lead_id,key))
                saved = c.fetchone()
                if saved:
                    if saved['request_hash'] != digest:
                        raise HTTPException(409, 'This save was already used. Refresh before recording another call.')
                    conn.rollback(); return {'success': True}
                reschedule = False
                if task_id:
                    c.execute("SELECT id,action_type FROM actions WHERE id=%s AND lead_id=%s AND user_id=%s AND status IN ('Pending','Missed') FOR UPDATE", (task_id,lead_id,user['id']))
                    task = c.fetchone()
                    if not task or task['action_type'] == 'Site Visit':
                        raise HTTPException(409, 'This task changed. Refresh the customer before saving.')
                    reschedule = bool(due and value in ('Call Later','No Answer') and task['action_type'] in ('Call','Followup'))
                    if reschedule:
                        c.execute("UPDATE actions SET status='Pending',due_date=%s,due_time=%s,is_notified=0,notification_last_at=NULL,assigned_notification_last_at=NULL,notification_frequency='daily' WHERE id=%s", (due.date(),due.strftime('%H:%M:%S'),task_id))
                    else:
                        c.execute("UPDATE actions SET status='Completed',outcome=%s,completed_at=NOW() WHERE id=%s", (value,task_id))
                now = datetime.now(IST)
                c.execute("""INSERT INTO actions (lead_id,user_id,assigned_to,title,description,outcome,status,action_type,priority,due_date,due_time,completed_at,notification_frequency)
                    VALUES (%s,%s,%s,%s,%s,%s,'Completed','Call','Medium',%s,%s,%s,'off')""", (lead_id,user['id'],user['id'],value+': '+row['name'],notes.strip(),value,now.date(),now.strftime('%H:%M:%S'),now.replace(tzinfo=None)))
                if due and not reschedule:
                    c.execute("""INSERT INTO actions (lead_id,user_id,assigned_to,title,description,status,action_type,priority,due_date,due_time,notification_frequency)
                        VALUES (%s,%s,%s,%s,%s,'Pending','Call','Medium',%s,%s,'daily')""", (lead_id,user['id'],user['id'],'Call '+row['name'],notes.strip(),due.date(),due.strftime('%H:%M:%S')))
                c.execute('INSERT INTO mobile_my_work_requests (user_id,lead_id,request_key,request_hash) VALUES (%s,%s,%s,%s)', (user['id'],lead_id,key,digest))
                conn.commit()
            except Exception:
                conn.rollback(); raise
        return {'success': True}

    from my_work_visits import register_visit_routes
    register_visit_routes(router, env, authorized, lead)

    from my_work_inventory import register_routes as register_inventory_routes
    register_inventory_routes(router, env, authorized, lead)

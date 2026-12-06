import os, json, sqlite3, hashlib, secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

BASE = Path(__file__).resolve().parent
DB_PATH = os.getenv('DATABASE_PATH', str(BASE / 'exam_system.db'))
ADMIN_ID = os.getenv('ADMIN_ID', 'STA10191646').upper()
ADMIN_NAME = os.getenv('ADMIN_NAME', 'Exam Administrator')
ADMIN_PASSWORD = os.getenv('ADMIN_PASSWORD', '').strip()

app = FastAPI(title='IFA Boru Online Examination API', version='1.0.0')

# Short-lived process-local login sessions. Restarting the server invalidates all tokens.
AUTH_SESSIONS: dict[str, dict[str, str]] = {}

def issue_session(user_id: str, role: str) -> str:
    token = secrets.token_urlsafe(32)
    AUTH_SESSIONS[token] = {'id': user_id, 'role': role}
    return token

def require_admin(request: Request) -> dict[str, str]:
    header = request.headers.get('authorization', '')
    scheme, _, token = header.partition(' ')
    session = AUTH_SESSIONS.get(token) if scheme.lower() == 'bearer' and token else None
    if not session or session.get('role') != 'admin':
        raise HTTPException(403, 'Administrator login is required to access answer keys.')
    return session


def conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    with conn() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS students(id TEXT PRIMARY KEY, full_name TEXT NOT NULL, track TEXT NOT NULL DEFAULT 'All', password_hash TEXT, changed INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS exams(id INTEGER PRIMARY KEY, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS questions(id INTEGER PRIMARY KEY, exam_id INTEGER NOT NULL, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS results(id TEXT PRIMARY KEY, data TEXT NOT NULL, submitted_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS attempts(student_id TEXT NOT NULL, exam_id INTEGER NOT NULL, submitted_at INTEGER NOT NULL, PRIMARY KEY(student_id, exam_id));
        ''')


def hash_pw(pw: str, salt: str | None = None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 180000).hex()
    return f'{salt}${digest}'


def verify_pw(pw: str, stored: str | None):
    if not stored: return False
    try:
        salt, expected = stored.split('$', 1)
        return secrets.compare_digest(hash_pw(pw, salt).split('$',1)[1], expected)
    except Exception: return False


def row_student(r):
    return {'id': r['id'], 'fullName': r['full_name'], 'track': r['track'], 'mustChangePassword': not bool(r['changed'])}


def get_exam(exam_id: int):
    with conn() as c:
        r = c.execute('SELECT data FROM exams WHERE id=?', (exam_id,)).fetchone()
        if not r: return None
        exam = json.loads(r['data'])
        qs = c.execute('SELECT data FROM questions WHERE exam_id=? ORDER BY id', (exam_id,)).fetchall()
        exam['questions'] = [json.loads(x['data']) for x in qs]
        return exam


def put_exam(exam: dict):
    eid = int(exam['id'])
    base = {k:v for k,v in exam.items() if k != 'questions'}
    with conn() as c:
        c.execute('INSERT OR REPLACE INTO exams(id,data) VALUES(?,?)', (eid,json.dumps(base)))
        for q in exam.get('questions', []):
            qid=int(q.get('id') or secrets.randbelow(2_000_000_000)+1)
            q['id']=qid
            c.execute('INSERT OR REPLACE INTO questions(id,exam_id,data) VALUES(?,?,?)',(qid,eid,json.dumps(q)))


@app.on_event('startup')
def startup(): init_db()

@app.get('/health')
def health(): return {'status':'ok','database':'sqlite','utc':datetime.now(timezone.utc).isoformat()}

@app.get('/')
def home(): return FileResponse(BASE/'index.html')

@app.get('/roster')
def roster():
    with conn() as c: rows=c.execute('SELECT * FROM students ORDER BY id').fetchall()
    return [row_student(r) for r in rows]

@app.post('/bootstrap')
def bootstrap(payload: dict):
    # First administrator login only seeds an empty server. Existing server data is never overwritten.
    with conn() as c:
        if c.execute('SELECT COUNT(*) FROM students').fetchone()[0] == 0:
            for s in payload.get('students', []):
                sid=str(s.get('id','')).strip().upper(); name=str(s.get('fullName') or s.get('full_name') or '').strip()
                if sid and name:
                    c.execute('INSERT OR IGNORE INTO students(id,full_name,track,password_hash,changed) VALUES(?,?,?,?,0)',(sid,name,s.get('track','All'),hash_pw('1234')))
        if c.execute('SELECT COUNT(*) FROM exams').fetchone()[0] == 0:
            for ex in payload.get('exams', []): put_exam(ex)
    return {'ok':True,'message':'Initial data checked; existing server data preserved.'}

@app.post('/roster/student')
def add_student(s: dict):
    sid=str(s.get('id','')).strip().upper(); name=str(s.get('fullName') or s.get('full_name') or '').strip()
    if not sid or not name: raise HTTPException(400,'Student ID and full name are required.')
    with conn() as c:
        old=c.execute('SELECT password_hash,changed FROM students WHERE id=?',(sid,)).fetchone()
        c.execute('INSERT OR REPLACE INTO students(id,full_name,track,password_hash,changed) VALUES(?,?,?,?,?)',(sid,name,s.get('track','All'),old['password_hash'] if old else hash_pw('1234'),old['changed'] if old else 0))
    return {'id':sid,'fullName':name,'track':s.get('track','All')}

@app.post('/roster/bulk')
def bulk_roster(payload: dict):
    count=0
    for s in payload.get('students', []): add_student(s); count+=1
    return {'ok':True,'count':count}

@app.delete('/roster/student/{student_id}')
def delete_student(student_id: str):
    with conn() as c: c.execute('DELETE FROM students WHERE id=?',(student_id.upper(),))
    return {'ok':True}

@app.post('/auth/login')
def login(payload: dict):
    role=payload.get('role'); sid=str(payload.get('user_id','')).strip().upper(); pw=str(payload.get('password',''))
    if role == 'admin':
        if not ADMIN_PASSWORD:
            raise HTTPException(503, 'Administrator password is not configured on the server. Set the ADMIN_PASSWORD environment variable.')
        if sid != ADMIN_ID or not secrets.compare_digest(pw, ADMIN_PASSWORD): raise HTTPException(401,'Invalid administrator ID or password.')
        return {'id':ADMIN_ID,'fullName':ADMIN_NAME,'role':'admin','track':'All','mustChangePassword':False,'token':issue_session(ADMIN_ID, 'admin')}
    if role != 'student': raise HTTPException(400,'Invalid role.')
    with conn() as c: r=c.execute('SELECT * FROM students WHERE id=?',(sid,)).fetchone()
    if not r: raise HTTPException(401,'Student ID not found. Ask the administrator to upload the student roster.')
    if not r['password_hash'] or not verify_pw(pw,r['password_hash']): raise HTTPException(401,'Incorrect student password.')
    return {'id':r['id'],'fullName':r['full_name'],'role':'student','track':r['track'],'mustChangePassword':not bool(r['changed']),'token':issue_session(r['id'], 'student')}

@app.post('/auth/change-password')
def change_password(p: dict):
    sid=str(p.get('user_id','')).upper(); current=str(p.get('current_password','')); new=str(p.get('new_password',''))
    if len(new)<4: raise HTTPException(400,'New password must be at least 4 characters.')
    with conn() as c:
        r=c.execute('SELECT * FROM students WHERE id=?',(sid,)).fetchone()
        if not r or not verify_pw(current,r['password_hash']): raise HTTPException(401,'Current password is incorrect.')
        c.execute('UPDATE students SET password_hash=?,changed=1 WHERE id=?',(hash_pw(new),sid))
    return {'ok':True}

@app.get('/exams')
def exams(request: Request, include_answers: bool=False):
    # Answer keys are never returned to anonymous users or student sessions.
    if include_answers:
        require_admin(request)
    with conn() as c: ids=[r['id'] for r in c.execute('SELECT id FROM exams ORDER BY id DESC').fetchall()]
    out=[]
    for eid in ids:
        ex=get_exam(eid)
        if not include_answers:
            for q in ex.get('questions',[]):
                for op in q.get('options',[]): op.pop('isCorrect',None)
        out.append(ex)
    return out

@app.post('/exams')
def create_exam(p: dict):
    eid=secrets.randbelow(2_000_000_000)+1
    start_at=int(p.get('scheduled_start_at') or 0)
    end_at=int(p.get('scheduled_end_at') or 0)
    if start_at and end_at and end_at <= start_at:
        raise HTTPException(400,'The closing date and time must be later than the opening date and time.')
    ex={'id':eid,'title':p.get('title','New exam'),'subject':p.get('subject',''),'track':p.get('track','All'),'durationMinutes':int(p.get('duration_minutes',30)),'passingScore':50,'quizPassword':p.get('quiz_password',''),'instructions':p.get('instructions',''),'scheduledStartAt':start_at,'scheduledEndAt':end_at,'questions':[]}
    put_exam(ex); return {'id':eid}

@app.post('/exams/{exam_id}/questions')
def add_question(exam_id: int,p: dict):
    ex=get_exam(exam_id)
    if not ex: raise HTTPException(404,'Exam not found.')
    qid=secrets.randbelow(2_000_000_000)+1; correct=str(p.get('correct_label','A')).upper()
    q={'id':qid,'text':p.get('text',''),'points':float(p.get('points',1)),'imageUrl':p.get('image_url',''),'options':[]}
    for i,label in enumerate(['A','B','C','D']):
        q['options'].append({'id':qid*10+i,'label':label,'text':p.get('option_'+label.lower(),''),'isCorrect':label==correct})
    with conn() as c: c.execute('INSERT INTO questions(id,exam_id,data) VALUES(?,?,?)',(qid,exam_id,json.dumps(q)))
    return {'id':qid}

@app.patch('/exams/{exam_id}')
def patch_exam(exam_id: int,p: dict):
    ex=get_exam(exam_id)
    if not ex: raise HTTPException(404,'Exam not found.')
    mapping={'duration_minutes':'durationMinutes','quiz_password':'quizPassword','title':'title','subject':'subject','track':'track','instructions':'instructions','scheduled_start_at':'scheduledStartAt','scheduled_end_at':'scheduledEndAt'}
    for k,v in p.items():
        if k in mapping: ex[mapping[k]]=int(v or 0) if k in ('scheduled_start_at','scheduled_end_at') else v
    start_at=int(ex.get('scheduledStartAt') or 0)
    end_at=int(ex.get('scheduledEndAt') or 0)
    if start_at and end_at and end_at <= start_at:
        raise HTTPException(400,'The closing date and time must be later than the opening date and time.')
    put_exam(ex); return {'ok':True}

@app.delete('/exams/{exam_id}')
def delete_exam(exam_id: int):
    with conn() as c:
        c.execute('DELETE FROM questions WHERE exam_id=?',(exam_id,)); c.execute('DELETE FROM exams WHERE id=?',(exam_id,)); c.execute('DELETE FROM attempts WHERE exam_id=?',(exam_id,))
    return {'ok':True}

@app.patch('/questions/{question_id}')
def patch_question(question_id: int,p: dict):
    with conn() as c: r=c.execute('SELECT data,exam_id FROM questions WHERE id=?',(question_id,)).fetchone()
    if not r: raise HTTPException(404,'Question not found.')
    q=json.loads(r['data'])
    if 'points' in p: q['points']=float(p['points'])
    with conn() as c: c.execute('UPDATE questions SET data=? WHERE id=?',(json.dumps(q),question_id))
    return {'ok':True}

@app.delete('/questions/{question_id}')
def delete_question(question_id: int):
    with conn() as c: c.execute('DELETE FROM questions WHERE id=?',(question_id,))
    return {'ok':True}

@app.post('/exams/{exam_id}/submit')
def submit(exam_id: int,p: dict):
    sid=str(p.get('student_user_id','')).strip().upper(); ex=get_exam(exam_id)
    if not ex: raise HTTPException(404,'This exam is not yet saved on the central server. Sign in as administrator and check the initial setup.')
    now=int(datetime.now(timezone.utc).timestamp()*1000)
    start_at=int(ex.get('scheduledStartAt') or 0)
    end_at=int(ex.get('scheduledEndAt') or 0)
    if start_at and now < start_at:
        raise HTTPException(403,'This examination is not open yet. Please return at the scheduled start time.')
    if end_at and now > end_at:
        raise HTTPException(403,'The examination access period has ended.')
    with conn() as c:
        student=c.execute('SELECT * FROM students WHERE id=?',(sid,)).fetchone()
        if not student: raise HTTPException(403,'Student is not in the central roster.')
        if c.execute('SELECT 1 FROM attempts WHERE student_id=? AND exam_id=?',(sid,exam_id)).fetchone(): raise HTTPException(409,'You have already submitted this examination.')
    if str(p.get('quiz_password','')) != str(ex.get('quizPassword','')): raise HTTPException(403,'Incorrect examination password.')
    answers=p.get('answers') or {}; score=0.0; maximum=0.0
    for q in ex.get('questions',[]):
        pts=float(q.get('points',1)); maximum+=pts
        correct=next((o.get('label') for o in q.get('options',[]) if o.get('isCorrect')),None)
        if correct and str(answers.get(str(q.get('id'))) or '').upper()==str(correct).upper(): score+=pts
    now=int(datetime.now(timezone.utc).timestamp()*1000)
    started_at=int(p.get('started_at') or now)
    if started_at > now or started_at < now - 48*60*60*1000: started_at=now
    rid=f'{sid}_{exam_id}_{now}'
    result={'id':rid,'examId':exam_id,'studentId':sid,'studentName':student['full_name'],'studentTrack':student['track'],'examTitle':ex['title'],'score':score,'maxScore':maximum,'flaggedCount':int(p.get('flagged_count',0)),'tabSwitches':int(p.get('tab_switches',0)),'status':p.get('custom_status') or ('Auto-Submitted (Time Expired)' if p.get('auto_submitted') else 'Submitted'),'startedAt':started_at,'submittedAt':now,'examDate':datetime.fromtimestamp(started_at/1000,timezone.utc).strftime('%Y-%m-%d'),'durationSeconds':max(0,int((now-started_at)/1000))}
    with conn() as c:
        c.execute('INSERT INTO results(id,data,submitted_at) VALUES(?,?,?)',(rid,json.dumps(result),now))
        c.execute('INSERT INTO attempts(student_id,exam_id,submitted_at) VALUES(?,?,?)',(sid,exam_id,now))
    return result

@app.get('/results')
def results():
    with conn() as c: rows=c.execute('SELECT data FROM results ORDER BY submitted_at DESC').fetchall()
    return [json.loads(r['data']) for r in rows]

@app.delete('/results/{result_id}')
def delete_result(result_id: str):
    with conn() as c:
        r=c.execute('SELECT data FROM results WHERE id=?',(result_id,)).fetchone()
        if r:
            d=json.loads(r['data']); c.execute('DELETE FROM attempts WHERE student_id=? AND exam_id=?',(d.get('studentId'),d.get('examId')))
            c.execute('DELETE FROM results WHERE id=?',(result_id,))
    return {'ok':True}

# Serve any optional images/background assets beside index.html.
if (BASE/'assets').exists(): app.mount('/assets',StaticFiles(directory=BASE/'assets'),name='assets')

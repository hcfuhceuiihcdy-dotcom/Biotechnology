'use strict';
const http=require('node:http'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {DatabaseSync}=require('node:sqlite');
const root=__dirname,store=process.env.DATA_DIR||path.join(root,'data'),pass=process.env.ADMIN_PASSWORD;
if(!pass || pass.length<12){console.error('Set ADMIN_PASSWORD to a strong password of at least 12 characters.');process.exit(1)}
fs.mkdirSync(path.join(store,'uploads'),{recursive:true});
const db=new DatabaseSync(path.join(store,'platform.sqlite'));
db.exec("PRAGMA foreign_keys=ON; CREATE TABLE IF NOT EXISTS subjects(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE); CREATE TABLE IF NOT EXISTS lectures(id INTEGER PRIMARY KEY, subject_id INTEGER NOT NULL REFERENCES subjects(id), title TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('theory','practical')), file TEXT NOT NULL, created INTEGER NOT NULL);");
const initial=['مبادئ التقنيات الأحيائية','بايلوجي حيوان عام','الكيمياء التحليلية','الإحصاء الحيوي','إنگليزي','ديمقراطية'];
if(!db.prepare('SELECT count(*) AS n FROM subjects').get().n)for(const name of initial)db.prepare('INSERT INTO subjects(name) VALUES(?)').run(name);
const sessions=new Map(), attempts=new Map(),hash=s=>crypto.createHash('sha256').update(s).digest();
function js(res,status,data){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(data))}
function cookie(req){return (req.headers.cookie||'').split(';').map(s=>s.trim()).find(s=>s.startsWith('session='))?.slice(8)}
function auth(req){let s=cookie(req),t=sessions.get(s);if(!t||t<Date.now()){sessions.delete(s);return false}return true}
function body(req,max){return new Promise((resolve,reject)=>{let n=0,chunks=[];req.on('data',c=>{n+=c.length;if(n>max){reject(Error('الملف أكبر من الحد المسموح'));req.destroy()}else chunks.push(c)});req.on('end',()=>resolve(Buffer.concat(chunks)));req.on('error',reject)})}
function sameOrigin(req){if(!req.headers.origin)return true;try{return new URL(req.headers.origin).host===req.headers.host}catch{return false}}
const headers={'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"};
http.createServer(async(req,res)=>{for(const [k,v] of Object.entries(headers))res.setHeader(k,v);try{
const u=new URL(req.url,'http://localhost'),p=u.pathname,m=req.method;
if(m==='GET'&&p==='/api/data')return js(res,200,{subjects:db.prepare('SELECT id,name FROM subjects ORDER BY id').all(),lectures:db.prepare('SELECT id,subject_id,title,kind,created FROM lectures ORDER BY id DESC').all(),admin:auth(req)});
if(m==='POST'&&!sameOrigin(req))return js(res,403,{error:'طلب غير مسموح'});
if(m==='POST'&&p==='/api/login'){
 const ip=req.socket.remoteAddress,now=Date.now();let a=attempts.get(ip)||{count:0,until:now+600000};if(now>a.until)a={count:0,until:now+600000};if(a.count>=10)return js(res,429,{error:'محاولات كثيرة، حاول بعد عشر دقائق'});a.count++;attempts.set(ip,a);
 const d=JSON.parse((await body(req,2048)).toString());if(typeof d.password!=='string'||!crypto.timingSafeEqual(hash(d.password),hash(pass)))return js(res,401,{error:'كلمة المرور غير صحيحة'});attempts.delete(ip);const token=crypto.randomBytes(32).toString('hex');sessions.set(token,now+28800000);res.setHeader('Set-Cookie',`session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${process.env.HTTPS==='true'?'; Secure':''}`);return js(res,200,{ok:true})}
if(m==='POST'&&p==='/api/logout'){sessions.delete(cookie(req));res.setHeader('Set-Cookie','session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');return js(res,200,{ok:true})}
if(p.startsWith('/api/')&&m==='POST'&&!auth(req))return js(res,401,{error:'يجب تسجيل دخول المشرف أولاً'});
if(m==='POST'&&p==='/api/subjects'){let d=JSON.parse((await body(req,4096)).toString()),name=String(d.name||'').trim();if(!name||name.length>100)return js(res,400,{error:'اكتب اسم مادة صالحاً'});try{db.prepare('INSERT INTO subjects(name) VALUES(?)').run(name)}catch{return js(res,400,{error:'اسم المادة موجود مسبقاً'})}return js(res,201,{ok:true})}
if(m==='POST'&&p==='/api/lectures'){let id=Number(u.searchParams.get('subject')),title=(u.searchParams.get('title')||'').trim(),kind=u.searchParams.get('kind');if(!Number.isSafeInteger(id)||!db.prepare('SELECT id FROM subjects WHERE id=?').get(id)||!title||title.length>140||!['theory','practical'].includes(kind))return js(res,400,{error:'يرجى تعبئة بيانات المحاضرة'});let file=await body(req,30*1024*1024);if(file.length<5||file.subarray(0,5).toString()!=='%PDF-')return js(res,400,{error:'يرجى اختيار ملف PDF صالح'});let key=crypto.randomUUID()+'.pdf';fs.writeFileSync(path.join(store,'uploads',key),file,{flag:'wx'});try{db.prepare('INSERT INTO lectures(subject_id,title,kind,file,created) VALUES(?,?,?,?,?)').run(id,title,kind,key,Date.now())}catch(e){fs.unlinkSync(path.join(store,'uploads',key));throw e}return js(res,201,{ok:true})}
if(m==='GET'&&/^\/files\/\d+$/.test(p)){let row=db.prepare('SELECT file FROM lectures WHERE id=?').get(Number(p.split('/')[2]));if(!row)return js(res,404,{error:'الملف غير موجود'});res.writeHead(200,{'Content-Type':'application/pdf','Content-Disposition':'inline; filename="lecture.pdf"','Cache-Control':'private, max-age=300'});return fs.createReadStream(path.join(store,'uploads',row.file)).pipe(res)}
if(m==='GET'&&['/','/app.js','/style.css'].includes(p)){let f=p==='/'?'index.html':p.slice(1),type=f.endsWith('.html')?'text/html':f.endsWith('.css')?'text/css':'text/javascript';res.writeHead(200,{'Content-Type':type+'; charset=utf-8'});return fs.createReadStream(path.join(root,'public',f)).pipe(res)}
return js(res,404,{error:'غير موجود'});
}catch(e){console.error(e);if(!res.headersSent&&!res.destroyed)js(res,500,{error:'صار خطأ، حاول مرة ثانية'})}}).listen(process.env.PORT||3000,'0.0.0.0',()=>console.log('Listening on '+(process.env.PORT||3000)));

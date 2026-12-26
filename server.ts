import 'dotenv/config';
import express from 'express';import cors from 'cors';import helmet from 'helmet';
import {Pool} from 'pg';import nodemailer from 'nodemailer';import crypto from 'crypto';
import {z} from 'zod';import {createClerkClient,verifyToken} from '@clerk/backend';
const FRONTS=process.env.FRONTEND_URL||'http://localhost:3000',FRONT=FRONTS.split(',')[0].trim(),MAIL='ritatechnology.tech@gmail.com',ADMIN=(process.env.ADMIN_EMAIL||'').toLowerCase();
const db=new Pool({connectionString:process.env.DATABASE_URL,max:3,ssl:/supabase|pooler/.test(process.env.DATABASE_URL||'')?{rejectUnauthorized:false}:undefined});
const NOTCH='https://api.notchpay.co',NKEY=process.env.NOTCHPAY_KEY||'',NSECRET=process.env.NOTCHPAY_WEBHOOK_SECRET||'';
const nh=()=>({Authorization:NKEY,'Content-Type':'application/json',Accept:'application/json'});
const clerk=createClerkClient({secretKey:process.env.CLERK_SECRET_KEY});
const SPORT=Number(process.env.SMTP_PORT||465);
const mailer=process.env.SMTP_HOST?nodemailer.createTransport({host:process.env.SMTP_HOST,port:SPORT,secure:SPORT===465,requireTLS:SPORT===587,connectionTimeout:8000,greetingTimeout:8000,socketTimeout:10000,auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}}):null;
// Envoi d'e-mail tolérant : ne bloque jamais l'API et journalise la cause exacte en cas d'échec
async function notify(to:string,subject:string,text:string,replyTo?:string){if(!mailer||!to)return false;
 try{await mailer.sendMail({from:process.env.MAIL_FROM||`Rita Technology <${process.env.SMTP_USER}>`,to,replyTo,subject,text});return true}catch(x:any){console.error('MAIL_FAIL',x.code||'',x.responseCode||'',x.message);return false}}
const app=express();app.use(helmet());app.use(cors({origin:FRONTS.split(',').map(x=>x.trim())}));
// Confirmation d'un paiement : on interroge toujours Notch Pay (jamais confiance au seul message reçu)
async function confirm(o:any):Promise<boolean>{if(!NKEY||o.status==='paid')return o.status==='paid';
 for(const ref of [o.notch_trx,o.notch_ref].filter(Boolean)){try{const r=await fetch(NOTCH+'/payments/'+encodeURIComponent(ref),{headers:nh()});if(!r.ok)continue;
  const j:any=await r.json(),t=j.transaction||j.data||j;
  if(t&&t.status==='complete'&&String(t.currency||'XAF').toUpperCase()==='XAF'&&Number(t.amount)>=o.amount){
   await db.query("UPDATE orders SET status='paid' WHERE id=$1",[o.id]);await db.query("UPDATE registrations SET status='paid' WHERE order_id=$1",[o.id]);
    await notify(o.email,'Paiement reçu — Rita Technology',`Bonjour ${o.name||''},\n\nNous avons bien reçu votre paiement de ${o.amount} FCFA pour : ${o.label}.\nVotre reçu est disponible dans « Mon espace » sur https://ritatechnology.tech/espace\n\nMerci de votre confiance.\nRita Technology — Les Pionniers du Numérique`);
    await notify(MAIL,`[Site] Paiement reçu : ${o.label}`,`${o.name} <${o.email}> a payé ${o.amount} FCFA (${o.label}), commande n°${o.id}.`);return true}}catch{}}
 return false}
// Webhook Notch Pay : signature HMAC-SHA256 du corps brut (avant express.json)
app.post('/api/webhook',express.raw({type:'*/*'}),async(req,res)=>{try{
 // La doc Notch Pay décrit 2 formats : HMAC-SHA256(corps, hash) ou SHA256(hash). On accepte les deux ; confirm() re-vérifie de toute façon auprès de Notch Pay.
 const sig=String(req.headers['x-notch-signature']||''),good=crypto.createHmac('sha256',NSECRET).update(req.body).digest('hex'),alt=crypto.createHash('sha256').update(NSECRET).digest('hex');
 const same=(a:string,b:string)=>a.length===b.length&&crypto.timingSafeEqual(Buffer.from(a),Buffer.from(b));
 if(!NSECRET||!(same(sig,good)||same(sig,alt)))return res.status(400).send('Signature invalide');
 const ev=JSON.parse(req.body.toString()),d=ev.data||{};
 if(ev.type==='payment.complete'){await init();const refs=[d.reference,d.merchant_reference,d.trxref].filter(Boolean);
  const o=(await db.query('SELECT * FROM orders WHERE notch_ref=ANY($1) OR notch_trx=ANY($1) LIMIT 1',[refs])).rows[0];if(o)await confirm(o)}
 res.json({received:true})}catch{res.status(400).send('Webhook invalide')}});
app.use(express.json());
let ready:Promise<any>|null=null;
const init=()=>ready||(ready=db.query(`CREATE TABLE IF NOT EXISTS orders(id SERIAL PRIMARY KEY,clerk_id TEXT,email TEXT,name TEXT,label TEXT,amount INT,status TEXT DEFAULT 'pending',created_at TIMESTAMPTZ DEFAULT now());
ALTER TABLE orders ADD COLUMN IF NOT EXISTS notch_ref TEXT;ALTER TABLE orders ADD COLUMN IF NOT EXISTS notch_trx TEXT;
CREATE TABLE IF NOT EXISTS events(id SERIAL PRIMARY KEY,title TEXT,description TEXT,location TEXT,start_at TIMESTAMPTZ,end_at TIMESTAMPTZ,deadline TIMESTAMPTZ,price INT,capacity INT DEFAULT 0,created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS registrations(id SERIAL PRIMARY KEY,event_id INT,clerk_id TEXT,name TEXT,email TEXT,order_id INT,status TEXT DEFAULT 'pending',created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS messages(id SERIAL PRIMARY KEY,name TEXT,email TEXT,subject TEXT,message TEXT,created_at TIMESTAMPTZ DEFAULT now());`));
app.use(async(_q,res,next)=>{try{await init();next()}catch(e:any){ready=null;res.status(500).json({error:'Base indisponible : '+e.message})}});
const hits=new Map<string,number[]>();
app.use((req,res,next)=>{const t=Date.now(),a=(hits.get(req.ip)||[]).filter(x=>t-x<60000);a.push(t);hits.set(req.ip,a);a.length>90?res.status(429).json({error:'Trop de requêtes'}):next()});
// Authentification : jeton de session Clerk vérifié côté serveur
const cache=new Map<string,any>();
const auth=async(req:any,res:any,next:any)=>{try{const p:any=await verifyToken((req.headers.authorization||'').replace('Bearer ',''),{secretKey:process.env.CLERK_SECRET_KEY});
 let u=cache.get(p.sub);if(!u){const c=await clerk.users.getUser(p.sub);const email=c.emailAddresses.find(e=>e.id===c.primaryEmailAddressId)?.emailAddress||'';
 u={id:p.sub,email,name:[c.firstName,c.lastName].filter(Boolean).join(' ')||email,isAdmin:!!ADMIN&&email.toLowerCase()===ADMIN};cache.set(p.sub,u)}
 req.user=u;next()}catch{res.status(401).json({error:'Non connecté'})}};
const admin=(req:any,res:any,next:any)=>req.user.isAdmin?next():res.status(403).json({error:'Réservé à l’administrateur'});
const fail=(res:any,e:any)=>res.status(400).json({error:e instanceof z.ZodError?e.issues[0].message:'Requête invalide'});
// Prestations (prix en FCFA, devise sans décimales)
const OFFERS:Record<string,[string,number]>={consulting:['Séance de consulting',25000],formation:['Inscription formation développement logiciel',75000],audit:['Audit réseaux & sécurité',50000]};
async function checkout(u:any,label:string,amount:number,orderId:number){
 const ref=`RITA-${orderId}-${crypto.randomBytes(4).toString('hex')}`;
 const r=await fetch(NOTCH+'/payments',{method:'POST',headers:nh(),body:JSON.stringify({amount,currency:'XAF',email:u.email,customer:{name:u.name,email:u.email},reference:ref,description:label,callback:FRONT+'/espace?paiement=ok'})});
 const j:any=await r.json().catch(()=>({}));if(!r.ok||!j.authorization_url)throw new Error(j.message||'Paiement indisponible');
 await db.query('UPDATE orders SET notch_ref=$1,notch_trx=$2 WHERE id=$3',[ref,j.transaction?.reference||null,orderId]);return j.authorization_url as string}
const order=async(u:any,label:string,amount:number,status:string)=>(await db.query('INSERT INTO orders(clerk_id,email,name,label,amount,status) VALUES($1,$2,$3,$4,$5,$6) RETURNING id',[u.id,u.email,u.name,label,amount,status])).rows[0].id;
app.get('/api/me',auth,(req:any,res)=>res.json(req.user));
app.get('/api/offers',(_,res)=>res.json(Object.entries(OFFERS).map(([id,[label,price]])=>({id,label,price}))));
app.post('/api/checkout',auth,async(req:any,res)=>{const o=OFFERS[req.body?.offer];if(!o)return res.status(400).json({error:'Offre inconnue'});if(!NKEY)return res.status(503).json({error:'Paiement non configuré'});
 try{res.json({url:await checkout(req.user,o[0],o[1],await order(req.user,o[0],o[1],'pending'))})}catch(e:any){res.status(500).json({error:e.message})}});
// Événements
const EV=`SELECT e.*,(SELECT count(*) FROM registrations r WHERE r.event_id=e.id AND r.status='paid')::int AS participants FROM events e`;
app.get('/api/events',async(_,res)=>res.json((await db.query(EV+' ORDER BY start_at')).rows));
app.post('/api/events/:id/register',auth,async(req:any,res)=>{const e=(await db.query(EV+' WHERE e.id=$1',[req.params.id])).rows[0];
 if(!e)return res.status(404).json({error:'Événement introuvable'});
 if(new Date()>new Date(e.deadline))return res.status(400).json({error:'Les inscriptions sont closes'});
 if(e.capacity&&e.participants>=e.capacity)return res.status(400).json({error:'Événement complet'});
 if((await db.query("SELECT 1 FROM registrations WHERE event_id=$1 AND clerk_id=$2 AND status='paid'",[e.id,req.user.id])).rows[0])return res.status(409).json({error:'Vous êtes déjà inscrit'});
 const free=e.price===0,oid=await order(req.user,'Événement : '+e.title,e.price,free?'paid':'pending');
 await db.query('INSERT INTO registrations(event_id,clerk_id,name,email,order_id,status) VALUES($1,$2,$3,$4,$5,$6)',[e.id,req.user.id,req.user.name,req.user.email,oid,free?'paid':'pending']);
 if(free)return res.json({free:true});if(!NKEY)return res.status(503).json({error:'Paiement non configuré'});
 try{res.json({url:await checkout(req.user,'Événement : '+e.title,e.price,oid)})}catch(x:any){res.status(500).json({error:x.message})}});
app.get('/api/my-orders',auth,async(req:any,res)=>{const q=()=>db.query('SELECT id,label,amount,status,created_at,notch_ref,notch_trx FROM orders WHERE clerk_id=$1 ORDER BY id DESC',[req.user.id]);
 let rows=(await q()).rows;const pend=rows.filter((o:any)=>o.status==='pending'&&o.notch_ref&&Date.now()-new Date(o.created_at).getTime()<2*864e5).slice(0,5);
 if(pend.length&&(await Promise.all(pend.map(confirm))).some(Boolean))rows=(await q()).rows;
 res.json(rows.map(({notch_ref,notch_trx,...o}:any)=>o))});
// Reçu imprimable : /api/receipt/tout ou /api/receipt/:id
app.get('/api/receipt/:id',auth,async(req:any,res)=>{const all=req.params.id==='tout';
 const q=await db.query(`SELECT * FROM orders WHERE clerk_id=$1 AND status='paid' ${all?'':'AND id=$2'} ORDER BY id`,all?[req.user.id]:[req.user.id,req.params.id]);
 res.json({name:req.user.name,email:req.user.email,items:q.rows,total:q.rows.reduce((s:number,o:any)=>s+o.amount,0)})});
// Administration (réservé à ADMIN_EMAIL)
const Ev=z.object({title:z.string().min(3,'Titre trop court'),description:z.string().default(''),location:z.string().default(''),start_at:z.string().datetime(),end_at:z.string().datetime(),deadline:z.string().datetime(),price:z.number().int().min(0),capacity:z.number().int().min(0)})
 .refine(e=>new Date(e.end_at)>new Date(e.start_at)&&new Date(e.deadline)<=new Date(e.start_at),{message:'Dates incohérentes : fin après début, et date limite avant le début'});
app.get('/api/admin/events',auth,admin,async(_,res)=>{const ev=(await db.query('SELECT * FROM events ORDER BY start_at DESC')).rows,rg=(await db.query('SELECT * FROM registrations ORDER BY created_at')).rows;
 res.json(ev.map((e:any)=>({...e,registrations:rg.filter((r:any)=>r.event_id===e.id)})))});
app.post('/api/admin/events',auth,admin,async(req,res)=>{try{const e=Ev.parse(req.body);
 res.json((await db.query('INSERT INTO events(title,description,location,start_at,end_at,deadline,price,capacity) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *',[e.title,e.description,e.location,e.start_at,e.end_at,e.deadline,e.price,e.capacity])).rows[0])}catch(e){fail(res,e)}});
app.delete('/api/admin/events/:id',auth,admin,async(req,res)=>{await db.query('DELETE FROM registrations WHERE event_id=$1',[req.params.id]);await db.query('DELETE FROM events WHERE id=$1',[req.params.id]);res.json({ok:true})});
app.post('/api/contact',async(req,res)=>{try{const m=z.object({name:z.string().min(2),email:z.string().email(),subject:z.string().default(''),message:z.string().min(10)}).parse(req.body);
 await db.query('INSERT INTO messages(name,email,subject,message) VALUES($1,$2,$3,$4)',[m.name,m.email,m.subject,m.message]);
 await notify(MAIL,`[Site] ${m.subject||'Nouveau message'} — ${m.name}`,m.message,m.email);
 res.json({ok:true})}catch(e){fail(res,e)}});

app.get('/',(_q,res)=>res.json({ok:true,service:'Rita Technology API'}));
// Diagnostic : état de la configuration (aucun secret n'est renvoyé)
app.get('/api/health',async(_,res)=>{let dbok=false;try{await db.query('SELECT 1');dbok=true}catch{}
 res.json({ok:dbok,db:dbok,clerk:!!process.env.CLERK_SECRET_KEY,notchpay:!!NKEY,webhook:!!NSECRET,smtp:!!mailer})});
app.post('/api/admin/mail-test',auth,admin,async(req:any,res)=>{const ok=await notify(req.user.email,'Test e-mail — Rita Technology','Si vous lisez ceci, le SMTP fonctionne.');res.json({sent:ok,to:req.user.email,hint:ok?undefined:'Voir les journaux Vercel (MAIL_FAIL)'})});
if(!process.env.VERCEL)app.listen(process.env.PORT||4000,()=>console.log('API Rita Technology prête'));
export default app;

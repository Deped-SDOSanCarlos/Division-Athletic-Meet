import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import jwt from "jsonwebtoken";
import cookieParser from "cookie-parser";
import bcrypt from "bcryptjs";
import pg from "pg";
import path from "node:path";
import { fileURLToPath } from "node:url";

const { Pool } = pg;
const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false });
const ADMIN = String(process.env.ADMIN_EMAIL || "cristian.damandaman@deped.gov.ph").toLowerCase();
const SECRET = process.env.SESSION_SECRET;
const __dirname = path.dirname(fileURLToPath(import.meta.url));
if (!SECRET) throw new Error("SESSION_SECRET is required");
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "10mb" }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });

async function init() {
  const sql = await import("node:fs/promises");
  const migration = await sql.readFile(path.join(__dirname, "migrations/001_init.sql"), "utf8");
  await pool.query(migration);
  const provincialMigration = await sql.readFile(path.join(__dirname, "migrations/002_provincial_architecture.sql"), "utf8");
  await pool.query(provincialMigration);
  const permissionsMigration = await sql.readFile(path.join(__dirname, "migrations/003_custom_roles_permissions.sql"), "utf8");
  await pool.query(permissionsMigration);
  const videoMigration = await sql.readFile(path.join(__dirname, "migrations/004_live_video.sql"), "utf8");
  await pool.query(videoMigration);
  await pool.query("ALTER TABLE app_admins ADD COLUMN IF NOT EXISTS password_hash TEXT");
  await pool.query("ALTER TABLE tm_accounts ADD COLUMN IF NOT EXISTS password_hash TEXT");
  await pool.query("ALTER TABLE events ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT true");
  if (process.env.ADMIN_PASSWORD) {
    const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
    await pool.query("UPDATE app_admins SET password_hash=$1 WHERE email=$2", [hash, ADMIN]);
  }
}
function tokenFor(email, role) { return jwt.sign({ email, role }, SECRET, { expiresIn: "12h", issuer: "division-athletic-meet" }); }
function setSession(res, email, role) {
  res.cookie("dam_session", tokenFor(email, role), { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "lax", maxAge: 12 * 60 * 60 * 1000, path: "/" });
}
async function identify(req, res, next) {
  try {
    const token = req.cookies.dam_session;
    if (!token) return res.status(401).json({ error: "Please sign in." });
    req.user = jwt.verify(token, SECRET, { issuer: "division-athletic-meet" });
    next();
  } catch { return res.status(401).json({ error: "Your session expired. Please sign in again." }); }
}
function adminOnly(req, res, next) { if (req.user?.role !== "admin" || req.user.email !== ADMIN) return res.status(403).json({ error: "Super Administrator access required." }); next(); }
async function tmOnly(req, res, next) {
  if (req.user?.role !== "tm") return res.status(403).json({ error: "Tournament Manager access required." });
  const q = await pool.query("SELECT a.active,COALESCE(array_agg(p.permission_key) FILTER (WHERE p.permission_key IS NOT NULL),'{}') AS permissions FROM tm_accounts a LEFT JOIN role_permissions p ON p.role_id=a.role_id WHERE a.email=$1 GROUP BY a.email,a.active", [req.user.email]);
  if (!q.rows[0]?.active) return res.status(403).json({ error: "Your account is inactive. Contact the Super Administrator." });
  req.permissions=q.rows[0].permissions||[];
  if (!req.permissions.includes("live.view") && !req.permissions.includes("event.create") && !req.permissions.includes("scoring.manage")) return res.status(403).json({ error: "Your assigned role has no Tournament Manager permissions." });
  next();
}
async function audit(actor, action, entity, id, details = {}) {
  await pool.query("INSERT INTO audit_logs(actor,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5::jsonb)", [actor, action, entity, id || null, JSON.stringify(details)]);
}
app.get("/health", (_req, res) => res.json({ ok: true }));
app.get("/api/session", identify, async (req, res) => res.json({ email: req.user.email, role: req.user.role }));
app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !password) return res.status(400).json({ error: "Enter your email address and password." });
    let role = "tm", account;
    if (email === ADMIN) {
      role = "admin";
      const q = await pool.query("SELECT email,password_hash FROM app_admins WHERE email=$1", [ADMIN]);
      account = q.rows[0];
      if (!account?.password_hash) return res.status(503).json({ error: "Super Admin password is not configured. Add ADMIN_PASSWORD in Render Environment." });
    } else {
      const q = await pool.query("SELECT email,password_hash,active FROM tm_accounts WHERE email=$1", [email]);
      account = q.rows[0];
      if (!account?.active || !account.password_hash) return res.status(403).json({ error: "This TM account is inactive or has no password. Contact the Super Administrator." });
    }
    if (!(await bcrypt.compare(password, account.password_hash))) return res.status(401).json({ error: "Incorrect email or password." });
    setSession(res, email, role);
    res.json({ ok: true, role, email });
  } catch (e) { console.error("Login error:", e); res.status(500).json({ error: "Unable to sign in right now." }); }
});
app.post("/api/auth/logout", (_req, res) => { res.clearCookie("dam_session", { path: "/" }); res.json({ ok: true }); });

app.get("/api/board", async (_req, res) => {
  const [teams, events, results, rules, settings] = await Promise.all([
    pool.query("SELECT id,name,division,color FROM teams WHERE active=true ORDER BY division,name"),
    pool.query("SELECT e.id,e.name,e.category,e.division,e.status,e.competition_type,s.name AS sport,p.name AS scoring_profile,COALESCE((SELECT json_agg(json_build_object('place',r.place,'points',r.points,'medal',r.medal) ORDER BY r.place) FROM event_scoring_assignments a JOIN scoring_profile_rules r ON r.profile_id=a.profile_id WHERE a.event_id=e.id),'[]'::json) AS scoring FROM events e LEFT JOIN sports s ON s.id=e.sport_id LEFT JOIN event_scoring_assignments a ON a.event_id=e.id LEFT JOIN scoring_profiles p ON p.id=a.profile_id WHERE e.active=true ORDER BY s.name,e.name"),
    pool.query("SELECT r.id,r.place,r.points,r.performance,r.remarks,r.reviewed_at,e.name AS event,e.category,e.division,t.name AS team,s.name AS sport FROM results r JOIN events e ON e.id=r.event_id JOIN teams t ON t.id=r.team_id LEFT JOIN sports s ON s.id=e.sport_id WHERE r.status='approved' ORDER BY r.reviewed_at DESC NULLS LAST,r.submitted_at DESC"),
    pool.query("SELECT place,points,medal FROM scoring_rules ORDER BY place"),
    pool.query("SELECT value FROM app_settings WHERE key='theme'")
  ]);
  res.json({ teams: teams.rows, events: events.rows, results: results.rows, rules: rules.rows, theme: settings.rows[0]?.value || {}, updatedAt: new Date().toISOString() });
});

app.get("/api/provincial/standings", async (_req,res) => {
  const [delegations,individual,team,legacy,adjustments] = await Promise.all([
    pool.query("SELECT id,name,code,color FROM delegations WHERE active=true ORDER BY name"),
    pool.query("SELECT a.delegation_id AS id,ir.place,ir.points,ir.medal FROM individual_results ir JOIN athletes a ON a.id=ir.athlete_id WHERE ir.status='approved'"),
    pool.query("SELECT t.delegation_id AS id,tr.place,tr.points,tr.medal FROM team_results tr JOIN teams t ON t.id=tr.team_id WHERE tr.status='approved' AND t.delegation_id IS NOT NULL"),
    pool.query("SELECT t.delegation_id AS id,r.place,r.points,CASE r.place WHEN 1 THEN 'Gold' WHEN 2 THEN 'Silver' WHEN 3 THEN 'Bronze' ELSE '' END AS medal FROM results r JOIN teams t ON t.id=r.team_id WHERE r.status='approved' AND t.delegation_id IS NOT NULL"),
    pool.query("SELECT delegation_id AS id,points FROM scoring_adjustments")
  ]);
  const rows = new Map(delegations.rows.map(d=>[d.id,{...d,gold:0,silver:0,bronze:0,points:0}]));
  for (const result of [...individual.rows,...team.rows,...legacy.rows]) {
    const row=rows.get(result.id); if(!row) continue;
    const medal=String(result.medal||"").toLowerCase();
    if(medal==="gold" || (!medal && Number(result.place)===1)) row.gold++;
    if(medal==="silver" || (!medal && Number(result.place)===2)) row.silver++;
    if(medal==="bronze" || (!medal && Number(result.place)===3)) row.bronze++;
    row.points+=Number(result.points||0);
  }
  for (const item of adjustments.rows) { const row=rows.get(item.id); if(row) row.points+=Number(item.points||0); }
  const values=[...rows.values()];
  const medalStandings=[...values].sort((a,b)=>b.gold-a.gold||b.silver-a.silver||b.bronze-a.bronze||a.name.localeCompare(b.name));
  const pointsStandings=[...values].sort((a,b)=>b.points-a.points||a.name.localeCompare(b.name));
  res.json({medalStandings,pointsStandings,champions:{medal:medalStandings[0]||null,points:pointsStandings[0]||null},updatedAt:new Date().toISOString()});
});

app.get("/api/provincial/admin", identify, adminOnly, async (_req,res) => {
  const [delegations,athletes,registrations,profiles,profileRules,assignments,individualResults,teamResults] = await Promise.all([
    pool.query("SELECT * FROM delegations ORDER BY name"),
    pool.query("SELECT a.*,d.name AS delegation FROM athletes a JOIN delegations d ON d.id=a.delegation_id ORDER BY d.name,a.last_name,a.first_name"),
    pool.query("SELECT r.*,a.first_name,a.last_name,e.name AS event FROM athlete_event_registrations r JOIN athletes a ON a.id=r.athlete_id JOIN events e ON e.id=r.event_id ORDER BY e.name,a.last_name"),
    pool.query("SELECT p.*,s.name AS sport FROM scoring_profiles p LEFT JOIN sports s ON s.id=p.sport_id ORDER BY p.competition_type,p.name"),
    pool.query("SELECT r.*,p.name AS profile_name FROM scoring_profile_rules r JOIN scoring_profiles p ON p.id=r.profile_id ORDER BY p.name,r.place"),
    pool.query("SELECT a.*,e.name AS event,p.name AS profile_name,p.competition_type FROM event_scoring_assignments a JOIN events e ON e.id=a.event_id JOIN scoring_profiles p ON p.id=a.profile_id ORDER BY e.name"),
    pool.query("SELECT r.*,e.name AS event,a.first_name,a.last_name,d.name AS delegation FROM individual_results r JOIN events e ON e.id=r.event_id JOIN athletes a ON a.id=r.athlete_id JOIN delegations d ON d.id=a.delegation_id ORDER BY r.submitted_at DESC LIMIT 300"),
    pool.query("SELECT r.*,e.name AS event,t.name AS team,d.name AS delegation FROM team_results r JOIN events e ON e.id=r.event_id JOIN teams t ON t.id=r.team_id LEFT JOIN delegations d ON d.id=t.delegation_id ORDER BY r.submitted_at DESC LIMIT 300")
  ]);
  res.json({delegations:delegations.rows,athletes:athletes.rows,registrations:registrations.rows,profiles:profiles.rows,profileRules:profileRules.rows,assignments:assignments.rows,individualResults:individualResults.rows,teamResults:teamResults.rows});
});

app.post("/api/provincial/admin", identify, adminOnly, async (req,res) => {
  const b=req.body||{}, action=String(b.action||"");
  if(action==="team"){
    const name=String(b.name||"").trim(),delegationId=String(b.delegation_id||"");
    if(!name||!delegationId)return res.status(400).json({error:"Team name and delegation are required."});
    const d=await pool.query("SELECT name FROM delegations WHERE id=$1 AND active=true",[delegationId]);
    if(!d.rowCount)return res.status(400).json({error:"Select a valid active delegation."});
    const q=await pool.query("INSERT INTO teams(name,division,color) VALUES($1,$2,$3) ON CONFLICT(name) DO UPDATE SET division=EXCLUDED.division,color=EXCLUDED.color,active=true RETURNING id,name,division,color",[name,d.rows[0].name,String(b.color||"#D7A94B")]);
    await pool.query("UPDATE teams SET delegation_id=$1 WHERE id=$2",[delegationId,q.rows[0].id]);
    await audit(ADMIN,"provincial-create-team","team",q.rows[0].id,{name,delegation_id:delegationId});
    return res.json({ok:true,team:q.rows[0]});
  }
  if(action==="delegation"){
    const name=String(b.name||"").trim(); if(!name)return res.status(400).json({error:"Delegation name is required."});
    const q=await pool.query("INSERT INTO delegations(name,code,color) VALUES($1,$2,$3) ON CONFLICT(name) DO UPDATE SET code=EXCLUDED.code,color=EXCLUDED.color,active=true RETURNING *",[name,String(b.code||"").trim(),String(b.color||"#D7A94B")]);
    await audit(ADMIN,"provincial-create-delegation","delegation",q.rows[0].id,{name}); return res.json({ok:true,delegation:q.rows[0]});
  }
  if(action==="athlete"){
    const delegationId=String(b.delegation_id||""),first=String(b.first_name||"").trim(),last=String(b.last_name||"").trim();
    if(!delegationId||!first||!last)return res.status(400).json({error:"Delegation, first name and last name are required."});
    const q=await pool.query("INSERT INTO athletes(delegation_id,athlete_no,first_name,middle_name,last_name,suffix,gender,birth_date,school) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *",[delegationId,String(b.athlete_no||"").trim()||null,first,String(b.middle_name||"").trim(),last,String(b.suffix||"").trim(),String(b.gender||"").trim(),b.birth_date||null,String(b.school||"").trim()]);
    await audit(ADMIN,"provincial-create-athlete","athlete",q.rows[0].id,{delegation_id:delegationId}); return res.json({ok:true,athlete:q.rows[0]});
  }
  if(action==="register-athlete"){
    const q=await pool.query("INSERT INTO athlete_event_registrations(athlete_id,event_id,category) VALUES($1,$2,$3) ON CONFLICT(athlete_id,event_id) DO UPDATE SET category=EXCLUDED.category,status='registered' RETURNING *",[b.athlete_id,b.event_id,String(b.category||"")]);
    await audit(ADMIN,"provincial-register-athlete","athlete_registration",q.rows[0].id,{athlete_id:b.athlete_id,event_id:b.event_id}); return res.json({ok:true,registration:q.rows[0]});
  }
  if(action==="register-team"){
    const q=await pool.query("INSERT INTO team_event_registrations(team_id,event_id) VALUES($1,$2) ON CONFLICT(team_id,event_id) DO UPDATE SET status='registered' RETURNING *",[b.team_id,b.event_id]);
    await audit(ADMIN,"provincial-register-team","team_registration",q.rows[0].id,{team_id:b.team_id,event_id:b.event_id}); return res.json({ok:true,registration:q.rows[0]});
  }
  if(action==="scoring-profile"){
    const type=String(b.competition_type||"");
    if(!["individual","team"].includes(type)||!String(b.name||"").trim()||!Array.isArray(b.rules)||!b.rules.length)return res.status(400).json({error:"Provide a profile name, competition type and placement rules."});
    const client=await pool.connect();
    try{
      await client.query("BEGIN");
      const p=await client.query("INSERT INTO scoring_profiles(name,competition_type,sport_id,category,is_default) VALUES($1,$2,$3,$4,false) RETURNING *",[String(b.name).trim(),type,b.sport_id||null,String(b.category||"")]);
      for(const r of b.rules){const place=Number(r.place),points=Number(r.points);if(!Number.isInteger(place)||place<1||place>20||!Number.isFinite(points)||points<0)throw new Error("Each scoring rule needs a placement from 1 to 20 and non-negative points.");await client.query("INSERT INTO scoring_profile_rules(profile_id,place,points,medal) VALUES($1,$2,$3,$4)",[p.rows[0].id,place,points,String(r.medal||"")]);}
      await client.query("COMMIT"); await audit(ADMIN,"provincial-create-scoring-profile","scoring_profile",p.rows[0].id,{competition_type:type}); return res.json({ok:true,profile:p.rows[0]});
    }catch(e){await client.query("ROLLBACK");throw e}finally{client.release()}
  }
  if(action==="assign-scoring"){
    const type=String(b.competition_type||""); const p=await pool.query("SELECT id FROM scoring_profiles WHERE id=$1 AND competition_type=$2 AND active=true",[b.profile_id,type]);
    if(!p.rowCount)return res.status(400).json({error:"Scoring profile does not match the event type."});
    await pool.query("UPDATE events SET competition_type=$1 WHERE id=$2",[type,b.event_id]);
    await pool.query("INSERT INTO event_scoring_assignments(event_id,profile_id,updated_by) VALUES($1,$2,$3) ON CONFLICT(event_id) DO UPDATE SET profile_id=EXCLUDED.profile_id,updated_by=EXCLUDED.updated_by,updated_at=now()",[b.event_id,b.profile_id,ADMIN]);
    await audit(ADMIN,"provincial-assign-scoring","event",b.event_id,{profile_id:b.profile_id,competition_type:type}); return res.json({ok:true});
  }
  if(action==="submit-individual"||action==="submit-team"){
    const type=action==="submit-individual"?"individual":"team",place=Number(b.place);
    if(!Number.isInteger(place)||place<1||place>20)return res.status(400).json({error:"Placement must be between 1 and 20."});
    const assignment=await pool.query("SELECT p.id FROM event_scoring_assignments a JOIN scoring_profiles p ON p.id=a.profile_id WHERE a.event_id=$1 AND p.competition_type=$2 AND p.active=true",[b.event_id,type]);
    if(!assignment.rowCount)return res.status(400).json({error:"Assign an active matching scoring profile to this event first."});
    const rule=await pool.query("SELECT points,medal FROM scoring_profile_rules WHERE profile_id=$1 AND place=$2",[assignment.rows[0].id,place]);
    if(!rule.rowCount)return res.status(400).json({error:"The assigned scoring profile has no rule for this placement."});
    let q;
    if(type==="individual")q=await pool.query("INSERT INTO individual_results(event_id,athlete_id,place,points,medal,performance,remarks,submitted_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id",[b.event_id,b.athlete_id,place,rule.rows[0].points,rule.rows[0].medal,String(b.performance||"").slice(0,100),String(b.remarks||"").slice(0,500),ADMIN]);
    else q=await pool.query("INSERT INTO team_results(event_id,team_id,place,points,medal,performance,remarks,submitted_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id",[b.event_id,b.team_id,place,rule.rows[0].points,rule.rows[0].medal,String(b.performance||"").slice(0,100),String(b.remarks||"").slice(0,500),ADMIN]);
    await audit(ADMIN,"provincial-submit-"+type+"-result",type+"_result",q.rows[0].id,{event_id:b.event_id,place}); return res.json({ok:true,id:q.rows[0].id,status:"pending"});
  }
  if(action==="adjustment"){
    const points=Number(b.points),reason=String(b.reason||"").trim();
    if(!b.delegation_id||!Number.isFinite(points)||!reason)return res.status(400).json({error:"Delegation, valid points and reason are required."});
    const q=await pool.query("INSERT INTO scoring_adjustments(delegation_id,points,reason,created_by) VALUES($1,$2,$3,$4) RETURNING id",[b.delegation_id,points,reason,ADMIN]);
    await audit(ADMIN,"provincial-scoring-adjustment","scoring_adjustment",q.rows[0].id,{delegation_id:b.delegation_id,points,reason}); return res.json({ok:true});
  }
  return res.status(400).json({error:"Unknown provincial administration action."});
});

app.put("/api/provincial/admin", identify, adminOnly, async (req,res) => {
  const b=req.body||{}, kind=String(b.kind||""), action=String(b.action||"");
  if(!["approve","reject"].includes(action)||!["individual","team"].includes(kind))return res.status(400).json({error:"Choose a valid result type and approval action."});
  const table=kind==="individual"?"individual_results":"team_results",status=action==="approve"?"approved":"rejected";
  const q=await pool.query("UPDATE "+table+" SET status=$1,reviewed_by=$2,reviewed_at=now(),review_note=$3 WHERE id=$4 AND status='pending' RETURNING id",[status,ADMIN,String(b.note||""),b.id]);
  if(!q.rowCount)return res.status(404).json({error:"Pending provincial result not found."});
  await audit(ADMIN,"provincial-"+status+"-"+kind+"-result",kind+"_result",b.id,{note:String(b.note||"")}); return res.json({ok:true});
});


app.get("/api/superadmin/roles",identify,adminOnly,async(_req,res)=>{
 const [roles,permissions]=await Promise.all([pool.query("SELECT * FROM role_definitions ORDER BY is_system DESC,name"),pool.query("SELECT role_id,permission_key FROM role_permissions")]);
 res.json({roles:roles.rows.map(r=>({...r,permissions:permissions.rows.filter(p=>p.role_id===r.id).map(p=>p.permission_key)}))});
});
app.post("/api/superadmin/roles",identify,adminOnly,async(req,res)=>{
 const name=String(req.body?.name||"").trim(),description=String(req.body?.description||"").trim();
 if(!name||name.length>60)return res.status(400).json({error:"Role name must be 1-60 characters."});
 const q=await pool.query("INSERT INTO role_definitions(name,description,is_system) VALUES($1,$2,false) RETURNING *",[name,description]);
 await audit(ADMIN,"create-role","role",q.rows[0].id,{name});res.json({ok:true,role:{...q.rows[0],permissions:[]}});
});
app.put("/api/superadmin/roles",identify,adminOnly,async(req,res)=>{
 const id=String(req.body?.id||""),name=String(req.body?.name||"").trim(),description=String(req.body?.description||"").trim(),permissions=Array.isArray(req.body?.permissions)?req.body.permissions:[];
 const allowed=new Set(["event.create","scoring.manage","live.view"]);
 if(!id||!name||name.length>60||permissions.some(p=>!allowed.has(p)))return res.status(400).json({error:"Provide a valid role name and supported permissions."});
 const q=await pool.query("UPDATE role_definitions SET name=$1,description=$2,updated_at=now() WHERE id=$3 AND is_system=false RETURNING id",[name,description,id]);
 if(!q.rowCount)return res.status(404).json({error:"Custom role not found. System roles cannot be renamed here."});
 await pool.query("DELETE FROM role_permissions WHERE role_id=$1",[id]);
 for(const p of permissions)await pool.query("INSERT INTO role_permissions(role_id,permission_key) VALUES($1,$2)",[id,p]);
 await audit(ADMIN,"update-role","role",id,{name,permissions});res.json({ok:true});
});
app.delete("/api/superadmin/roles",identify,adminOnly,async(req,res)=>{
 const id=String(req.body?.id||"");
 const used=await pool.query("SELECT 1 FROM tm_accounts WHERE role_id=$1 LIMIT 1",[id]);
 if(used.rowCount)return res.status(409).json({error:"Reassign accounts before deleting this role."});
 const q=await pool.query("DELETE FROM role_definitions WHERE id=$1 AND is_system=false RETURNING id",[id]);
 if(!q.rowCount)return res.status(404).json({error:"Custom role not found or cannot be deleted."});
 await audit(ADMIN,"delete-role","role",id);res.json({ok:true});
});
app.get("/api/superadmin/accounts",identify,adminOnly,async(_req,res)=>{
 const q=await pool.query("SELECT a.email,a.display_name,a.active,a.role_id,r.name AS role_name,COALESCE((SELECT json_agg(sport_id) FROM tm_sport_assignments WHERE email=a.email),'[]'::json) AS sport_ids,COALESCE((SELECT json_agg(event_id) FROM tm_event_assignments WHERE email=a.email),'[]'::json) AS event_ids FROM tm_accounts a LEFT JOIN role_definitions r ON r.id=a.role_id ORDER BY a.display_name,a.email");
 res.json({accounts:q.rows});
});
app.put("/api/superadmin/accounts",identify,adminOnly,async(req,res)=>{
 const email=String(req.body?.email||"").trim().toLowerCase(),roleId=String(req.body?.role_id||"");
 const sports=Array.isArray(req.body?.sport_ids)?req.body.sport_ids:[],events=Array.isArray(req.body?.event_ids)?req.body.event_ids:[];
 if(!email||!roleId)return res.status(400).json({error:"Choose an account and role."});
 const [account,role]=await Promise.all([pool.query("SELECT email FROM tm_accounts WHERE email=$1",[email]),pool.query("SELECT id FROM role_definitions WHERE id=$1",[roleId])]);
 if(!account.rowCount||!role.rowCount)return res.status(404).json({error:"Account or role not found."});
 await pool.query("UPDATE tm_accounts SET role_id=$1 WHERE email=$2",[roleId,email]);
 await pool.query("DELETE FROM tm_sport_assignments WHERE email=$1",[email]);
 await pool.query("DELETE FROM tm_event_assignments WHERE email=$1",[email]);
 for(const id of sports)await pool.query("INSERT INTO tm_sport_assignments(email,sport_id) SELECT $1,id FROM sports WHERE id=$2 AND active=true ON CONFLICT DO NOTHING",[email,id]);
 for(const id of events)await pool.query("INSERT INTO tm_event_assignments(email,event_id) SELECT $1,id FROM events WHERE id=$2 AND active=true ON CONFLICT DO NOTHING",[email,id]);
 await audit(ADMIN,"assign-role-and-scope","tm_account",email,{role_id:roleId,sports,events});res.json({ok:true});
});

app.get("/api/admin", identify, adminOnly, async (_req, res) => {
  const [teams,sports,events,pending,tms,rules,invites,auditRows,allResults] = await Promise.all([
    pool.query("SELECT * FROM teams ORDER BY division,name"),
    pool.query("SELECT * FROM sports ORDER BY name"),
    pool.query("SELECT e.*,s.name AS sport FROM events e LEFT JOIN sports s ON s.id=e.sport_id ORDER BY s.name,e.name"),
    pool.query("SELECT r.*,e.name AS event,e.category,t.name AS team,s.name AS sport FROM results r JOIN events e ON e.id=r.event_id JOIN teams t ON t.id=r.team_id LEFT JOIN sports s ON s.id=e.sport_id WHERE r.status='pending' ORDER BY r.submitted_at"),
    pool.query("SELECT * FROM tm_accounts ORDER BY display_name,email"),
    pool.query("SELECT * FROM scoring_rules ORDER BY place"),
    pool.query("SELECT email,display_name,invited_at,active FROM invited_users ORDER BY invited_at DESC"),
    pool.query("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 200"),
    pool.query("SELECT r.*,e.name AS event,e.category,t.name AS team,s.name AS sport FROM results r JOIN events e ON e.id=r.event_id JOIN teams t ON t.id=r.team_id LEFT JOIN sports s ON s.id=e.sport_id ORDER BY r.submitted_at DESC LIMIT 300")
  ]);
  res.json({ admin: { email: ADMIN, display_name: "Super Administrator" }, teams: teams.rows, sports: sports.rows, events: events.rows, pending: pending.rows, results: allResults.rows, tms: tms.rows, rules: rules.rows, invites: invites.rows, audit: auditRows.rows });
});
app.post("/api/admin", identify, adminOnly, async (req, res) => {
  const b = req.body || {}; const action = String(b.action || "");
  if (action === "team") {
    if (!String(b.name || "").trim()) return res.status(400).json({ error: "Team name required." });
    await pool.query("INSERT INTO teams(name,division,color) VALUES($1,$2,$3) ON CONFLICT(name) DO UPDATE SET division=EXCLUDED.division,color=EXCLUDED.color,active=true", [b.name.trim(),b.division || "Overall",b.color || "#D7A94B"]);
  } else if (action === "sport") {
    if (!String(b.name || "").trim()) return res.status(400).json({ error: "Sport name required." });
    await pool.query("INSERT INTO sports(name) VALUES($1) ON CONFLICT(name) DO UPDATE SET active=true", [b.name.trim()]);
  } else if (action === "event") {
    if (!b.sport_id || !String(b.name || "").trim()) return res.status(400).json({ error: "Sport and event name required." });
    await pool.query("INSERT INTO events(sport_id,name,category,division) VALUES($1,$2,$3,$4)", [b.sport_id,b.name.trim(),b.category || "",b.division || "Overall"]);
  } else if (action === "scoring") {
    for (const r of (Array.isArray(b.rules) ? b.rules : [])) await pool.query("INSERT INTO scoring_rules(place,points,medal) VALUES($1,$2,$3) ON CONFLICT(place) DO UPDATE SET points=EXCLUDED.points,medal=EXCLUDED.medal", [Number(r.place),Number(r.points),r.medal || ""]);
  } else if (action === "tm") {
    const email = String(b.email || "").trim().toLowerCase();
    const password = String(b.password || "");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "Valid TM email required." });
    if (password.length < 10) return res.status(400).json({ error: "Set a temporary password with at least 10 characters." });
    const ids = Array.isArray(b.event_ids) ? b.event_ids : [];
    if (!ids.length) return res.status(400).json({ error: "Assign at least one event." });
    const passwordHash = await bcrypt.hash(password, 12);
    await pool.query("INSERT INTO invited_users(email,display_name,active) VALUES($1,$2,true) ON CONFLICT(email) DO UPDATE SET display_name=EXCLUDED.display_name,active=true", [email,b.display_name || email]);
    await pool.query("INSERT INTO tm_accounts(email,display_name,password_hash,active) VALUES($1,$2,$3,true) ON CONFLICT(email) DO UPDATE SET display_name=EXCLUDED.display_name,password_hash=EXCLUDED.password_hash,active=true", [email,b.display_name || email,passwordHash]);
    await pool.query("UPDATE tm_accounts SET role_id=COALESCE(role_id,(SELECT id FROM role_definitions WHERE name='Tournament Manager')) WHERE email=$1",[email]);
    await pool.query("DELETE FROM tm_event_assignments WHERE email=$1", [email]);
    for (const id of ids) await pool.query("INSERT INTO tm_event_assignments(email,event_id) VALUES($1,$2) ON CONFLICT DO NOTHING", [email,id]);
    await pool.query("DELETE FROM tm_sport_assignments WHERE email=$1",[email]);
    await pool.query("INSERT INTO tm_sport_assignments(email,sport_id) SELECT $1,e.sport_id FROM tm_event_assignments a JOIN events e ON e.id=a.event_id WHERE a.email=$1 AND e.sport_id IS NOT NULL ON CONFLICT DO NOTHING",[email]);
  } else if (action === "import-results") {
    const rows=Array.isArray(b.rows)?b.rows:[];
    if(!rows.length)return res.status(400).json({error:"No result rows were supplied."});
    if(rows.length>500)return res.status(400).json({error:"A maximum of 500 rows can be imported per batch."});
    const [events,teams,rules]=await Promise.all([pool.query("SELECT id,name,category FROM events WHERE active=true"),pool.query("SELECT id,name FROM teams WHERE active=true"),pool.query("SELECT place,points FROM scoring_rules")]);
    const norm=v=>String(v??"").trim().toLocaleLowerCase();
    const outcomes=[];
    for(let index=0;index<rows.length;index++){
      const row=rows[index]||{},event=events.rows.find(e=>norm(e.name)===norm(row.event_name)&&(norm(row.category)===""||norm(e.category)===norm(row.category))),team=teams.rows.find(t=>norm(t.name)===norm(row.team_name)),place=Number(row.place),rule=rules.rows.find(r=>Number(r.place)===place);
      let error="";
      if(!row.event_name||!event)error="Event not found. Check Event Name and Category against the reference list.";
      else if(!team)error="Team not found. Check Team Name against the reference list.";
      else if(!Number.isInteger(place)||place<1||place>8||!rule)error="Invalid placement or no scoring rule configured.";
      if(error){outcomes.push({row:index+2,status:"error",message:error});continue}
      const dup=await pool.query("SELECT id FROM results WHERE event_id=$1 AND place=$2 AND status IN('pending','approved')",[event.id,place]);
      if(dup.rowCount){outcomes.push({row:index+2,status:"error",message:"A pending or approved result already exists for this event and placement."});continue}
      const points=row.points===""||row.points===undefined?Number(rule.points):Number(row.points);
      if(!Number.isFinite(points)||points<0){outcomes.push({row:index+2,status:"error",message:"Points must be a valid non-negative number."});continue}
      const q=await pool.query("INSERT INTO results(event_id,team_id,place,points,performance,remarks,submitted_by,status) VALUES($1,$2,$3,$4,$5,$6,$7,'pending') RETURNING id",[event.id,team.id,place,points,String(row.performance||"").slice(0,100),String(row.remarks||"").slice(0,500),ADMIN]);
      await audit(ADMIN,"csv-import-pending","result",q.rows[0].id,{event_id:event.id,team_id:team.id,place,points,csv_row:index+2});
      outcomes.push({row:index+2,status:"pending",id:q.rows[0].id,message:"Added to Pending Approval."});
    }
    await audit(ADMIN,"csv-import","results",null,{total:rows.length,accepted:outcomes.filter(x=>x.status==="pending").length,rejected:outcomes.filter(x=>x.status==="error").length});
    return res.json({ok:true,accepted:outcomes.filter(x=>x.status==="pending").length,rejected:outcomes.filter(x=>x.status==="error").length,outcomes});
  } else if (action === "manual-result") {
    const eventId=String(b.event_id||""), teamId=String(b.team_id||""), place=Number(b.place);
    if(!eventId||!teamId||!Number.isInteger(place)||place<1||place>8)return res.status(400).json({error:"Choose an event, team, and valid placement."});
    const [event,team,rule,duplicate]=await Promise.all([
      pool.query("SELECT id FROM events WHERE id=$1 AND active=true",[eventId]),
      pool.query("SELECT id FROM teams WHERE id=$1 AND active=true",[teamId]),
      pool.query("SELECT points FROM scoring_rules WHERE place=$1",[place]),
      pool.query("SELECT id FROM results WHERE event_id=$1 AND place=$2 AND status IN('pending','approved')",[eventId,place])
    ]);
    if(!event.rowCount)return res.status(400).json({error:"Select an active event."});
    if(!team.rowCount)return res.status(400).json({error:"Select an active team."});
    if(!rule.rowCount)return res.status(400).json({error:"No scoring rule exists for this placement."});
    if(duplicate.rowCount)return res.status(409).json({error:"A result for this event and placement already exists. Correct or delete it first."});
    const points=b.points===undefined||b.points===""?Number(rule.rows[0].points):Number(b.points);
    if(!Number.isFinite(points)||points<0)return res.status(400).json({error:"Enter valid non-negative points."});
    const q=await pool.query("INSERT INTO results(event_id,team_id,place,points,performance,remarks,submitted_by,status,reviewed_by,reviewed_at) VALUES($1,$2,$3,$4,$5,$6,$7,'approved',$7,now()) RETURNING id",[eventId,teamId,place,points,String(b.performance||"").slice(0,100),String(b.remarks||"").slice(0,500),ADMIN]);
    await audit(ADMIN,"manual-approved-result","result",q.rows[0].id,{event_id:eventId,team_id:teamId,place,points});
  } else return res.status(400).json({ error: "Unknown action." });
  await audit(ADMIN, action, "configuration", null, b);
  res.json({ ok: true });
});
app.put("/api/admin", identify, adminOnly, async (req, res) => {
  const b = req.body || {}; const id = String(b.id || "");
  if (b.action === "approve" || b.action === "reject") {
    const status = b.action === "approve" ? "approved" : "rejected";
    const q = await pool.query("UPDATE results SET status=$1,reviewed_by=$2,reviewed_at=now(),review_note=$3 WHERE id=$4 AND status='pending' RETURNING id", [status,ADMIN,b.note || "",id]);
    if (!q.rowCount) return res.status(404).json({ error: "Pending result not found." });
    await audit(ADMIN,status,"result",id,{note:b.note || ""});
    return res.json({ ok: true });
  }
  if (b.action === "tm-active") {
    await pool.query("UPDATE tm_accounts SET active=$1 WHERE email=$2", [!!b.active,String(b.email || "").toLowerCase()]);
    await pool.query("UPDATE invited_users SET active=$1 WHERE email=$2", [!!b.active,String(b.email || "").toLowerCase()]);
    await audit(ADMIN,"tm-active","tm",b.email,{active:!!b.active});
    return res.json({ ok: true });
  }
  if (b.action === "team-edit") {
    const q=await pool.query("UPDATE teams SET name=$1,division=$2,color=$3 WHERE id=$4 RETURNING id",[String(b.name||"").trim(),String(b.division||"Overall"),String(b.color||"#D7A94B"),id]);
    if(!q.rowCount)return res.status(404).json({error:"Team not found."});
    await audit(ADMIN,"update","team",id,{name:b.name,division:b.division,color:b.color});return res.json({ok:true});
  }
  if (b.action === "sport-edit") {
    const q=await pool.query("UPDATE sports SET name=$1 WHERE id=$2 RETURNING id",[String(b.name||"").trim(),id]);
    if(!q.rowCount)return res.status(404).json({error:"Sport not found."});
    await audit(ADMIN,"update","sport",id,{name:b.name});return res.json({ok:true});
  }
  if (b.action === "event-edit") {
    const q=await pool.query("UPDATE events SET sport_id=$1,name=$2,category=$3,division=$4,status=$5 WHERE id=$6 RETURNING id",[b.sport_id||null,String(b.name||"").trim(),String(b.category||""),String(b.division||"Overall"),["scheduled","in_progress","completed"].includes(b.status)?b.status:"scheduled",id]);
    if(!q.rowCount)return res.status(404).json({error:"Event not found."});
    await audit(ADMIN,"update","event",id,{name:b.name,category:b.category,division:b.division});return res.json({ok:true});
  }
  if (b.action === "result-edit") {
    const q=await pool.query("UPDATE results SET event_id=$1,team_id=$2,place=$3,points=$4,performance=$5,remarks=$6,status='pending',reviewed_by=NULL,reviewed_at=NULL,review_note=NULL WHERE id=$7 RETURNING id",[b.event_id,b.team_id,Number(b.place),Number(b.points),String(b.performance||"").slice(0,100),String(b.remarks||"").slice(0,500),id]);
    if(!q.rowCount)return res.status(404).json({error:"Result not found."});
    await audit(ADMIN,"correct-and-requeue","result",id,{event_id:b.event_id,team_id:b.team_id,place:b.place});return res.json({ok:true,message:"Corrected result returned to pending approval."});
  }
  res.status(400).json({ error: "Unknown update." });
});
app.delete("/api/admin", identify, adminOnly, async (req, res) => {
  const b=req.body||{}, action=String(b.action||""), id=String(b.id||"");
  if(action==="tm"){const email=String(b.email||"").toLowerCase();await pool.query("UPDATE tm_accounts SET active=false WHERE email=$1",[email]);await pool.query("UPDATE invited_users SET active=false WHERE email=$1",[email]);await audit(ADMIN,"tm-disabled","tm",email);return res.json({ok:true})}
  if(action==="team"){const q=await pool.query("UPDATE teams SET active=false WHERE id=$1 RETURNING id",[id]);if(!q.rowCount)return res.status(404).json({error:"Team not found."});await audit(ADMIN,"archive","team",id);return res.json({ok:true,message:"Team archived; historical results retained."})}
  if(action==="sport"){const q=await pool.query("UPDATE sports SET active=false WHERE id=$1 RETURNING id",[id]);if(!q.rowCount)return res.status(404).json({error:"Sport not found."});await audit(ADMIN,"archive","sport",id);return res.json({ok:true,message:"Sport archived."})}
  if(action==="event"){const q=await pool.query("UPDATE events SET active=false WHERE id=$1 RETURNING id",[id]);if(!q.rowCount)return res.status(404).json({error:"Event not found."});await audit(ADMIN,"archive","event",id);return res.json({ok:true,message:"Event archived; historical results retained."})}
  if(action==="result"){const q=await pool.query("DELETE FROM results WHERE id=$1 RETURNING id,event_id,team_id,place,points,status,submitted_by",[id]);if(!q.rowCount)return res.status(404).json({error:"Result not found."});await audit(ADMIN,"delete","result",id,q.rows[0]);return res.json({ok:true,message:"Result deleted and recorded in the audit log."})}
  return res.status(400).json({error:"Choose a supported record to remove."});
});

app.get("/api/tm",identify,tmOnly,async(req,res)=>{
 const email=req.user.email;
 const [events,sports,live]=await Promise.all([
  pool.query("SELECT e.id,e.name,e.category,e.division,e.sport_id,s.name AS sport,a.profile_id,p.name AS scoring_profile FROM tm_event_assignments x JOIN events e ON e.id=x.event_id LEFT JOIN sports s ON s.id=e.sport_id LEFT JOIN event_scoring_assignments a ON a.event_id=e.id LEFT JOIN scoring_profiles p ON p.id=a.profile_id WHERE x.email=$1 AND e.active=true ORDER BY s.name,e.name",[email]),
  pool.query("SELECT s.id,s.name FROM tm_sport_assignments a JOIN sports s ON s.id=a.sport_id WHERE a.email=$1 AND s.active=true ORDER BY s.name",[email]),
  pool.query("SELECT value FROM app_settings WHERE key='live_bulletin'")
 ]);
 res.json({tm:{email},permissions:req.permissions,events:events.rows,sports:sports.rows,live:live.rows[0]?.value||{}});
});
app.post("/api/tm",identify,tmOnly,async(req,res)=>{
 const b=req.body||{},action=String(b.action||"");
 if(action==="event"){
  if(!req.permissions.includes("event.create"))return res.status(403).json({error:"Your role cannot create events."});
  const sportId=String(b.sport_id||""),name=String(b.name||"").trim();
  if(!sportId||!name)return res.status(400).json({error:"Choose an assigned sport and enter an event name."});
  const scope=await pool.query("SELECT 1 FROM tm_sport_assignments WHERE email=$1 AND sport_id=$2",[req.user.email,sportId]);
  if(!scope.rowCount)return res.status(403).json({error:"You may only add events under sports assigned to your account."});
  const q=await pool.query("INSERT INTO events(sport_id,name,category,division,competition_type) VALUES($1,$2,$3,$4,$5) RETURNING id,name,category,division,sport_id",[sportId,name,String(b.category||"").slice(0,100),String(b.division||"Overall").slice(0,100),["individual","team"].includes(b.competition_type)?b.competition_type:"team"]);
  await pool.query("INSERT INTO tm_event_assignments(email,event_id) VALUES($1,$2) ON CONFLICT DO NOTHING",[req.user.email,q.rows[0].id]);
  await audit(req.user.email,"tm-create-event","event",q.rows[0].id,{sport_id:sportId,name});
  return res.json({ok:true,event:q.rows[0],message:"Event created and added to the live event list."});
 }
 if(action==="scoring"){
  if(!req.permissions.includes("scoring.manage"))return res.status(403).json({error:"Your role cannot manage scoring."});
  const eventId=String(b.event_id||""),rules=Array.isArray(b.rules)?b.rules:[];
  if(!eventId||!rules.length||rules.length>20)return res.status(400).json({error:"Choose an assigned event and provide 1-20 scoring placements."});
  const assigned=await pool.query("SELECT e.id,e.sport_id,e.competition_type FROM tm_event_assignments a JOIN events e ON e.id=a.event_id WHERE a.email=$1 AND a.event_id=$2 AND e.active=true",[req.user.email,eventId]);
  if(!assigned.rowCount)return res.status(403).json({error:"Scoring can only be configured for events assigned to your account."});
  const client=await pool.connect();
  try{
   await client.query("BEGIN");
   const profile=await client.query("INSERT INTO scoring_profiles(name,competition_type,sport_id,category,is_default) VALUES($1,$2,$3,$4,false) RETURNING id",["TM "+req.user.email+" "+eventId+" "+Date.now(),assigned.rows[0].competition_type,assigned.rows[0].sport_id,""]);
   const seen=new Set();
   for(const r of rules){const place=Number(r.place),points=Number(r.points);if(!Number.isInteger(place)||place<1||place>20||!Number.isFinite(points)||points<0||seen.has(place))throw new Error("Placements must be unique (1-20) with non-negative points.");seen.add(place);await client.query("INSERT INTO scoring_profile_rules(profile_id,place,points,medal) VALUES($1,$2,$3,$4)",[profile.rows[0].id,place,points,String(r.medal||"").slice(0,20)]);}
   await client.query("INSERT INTO event_scoring_assignments(event_id,profile_id,updated_by) VALUES($1,$2,$3) ON CONFLICT(event_id) DO UPDATE SET profile_id=EXCLUDED.profile_id,updated_by=EXCLUDED.updated_by,updated_at=now()",[eventId,profile.rows[0].id,req.user.email]);
   await client.query("COMMIT");
   await audit(req.user.email,"tm-update-event-scoring","event",eventId,{profile_id:profile.rows[0].id});
   return res.json({ok:true,message:"Event scoring saved. The event and scoring configuration are available for live viewing."});
  }catch(e){await client.query("ROLLBACK");return res.status(400).json({error:e.message||"Unable to save scoring."})}finally{client.release()}
 }
 return res.status(403).json({error:"Tournament Managers cannot submit, approve, or publish results."});
});
app.get("/api/audit", identify, adminOnly, async (_req,res) => { const q = await pool.query("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 200"); res.json({ rows:q.rows }); });
app.put("/api/theme", identify, adminOnly, async (req,res) => {
  const value = req.body || {};
  await pool.query("INSERT INTO app_settings(key,value,updated_at) VALUES('theme',$1::jsonb,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()", [JSON.stringify(value)]);
  await audit(ADMIN,"theme-updated","settings",null,{keys:Object.keys(value)});
  res.json({ok:true});
});
app.get("/api/results-template.csv", identify, adminOnly, async (_req,res)=>{
 const csv=["Event Name,Category,Team Name,Place,Performance,Remarks","100m Dash,Secondary Boys,Sample School,1,11.25 sec,Replace this sample row with actual results"].join("\r\n");
 res.setHeader("Content-Type","text/csv; charset=utf-8");res.setHeader("Content-Disposition",'attachment; filename="Division_Athletic_Meet_Results_Template.csv"');res.send("\uFEFF"+csv);
});
app.get("/api/results-reference.csv", identify, adminOnly, async (_req,res)=>{
 const [events,teams]=await Promise.all([pool.query("SELECT e.name,e.category,e.division,s.name AS sport FROM events e LEFT JOIN sports s ON s.id=e.sport_id WHERE e.active=true ORDER BY s.name,e.name"),pool.query("SELECT name,division FROM teams WHERE active=true ORDER BY name")]);
 const q=v=>'"'+String(v??"").replace(/"/g,'""')+'"';
 const lines=["Record Type,Sport,Event Name,Category,Division,Team Name","EVENT",...events.rows.map(e=>["EVENT",e.sport,e.name,e.category,e.division,""].map(q).join(",")),"TEAM",...teams.rows.map(t=>["TEAM","","","",t.division,t.name].map(q).join(","))];
 res.setHeader("Content-Type","text/csv; charset=utf-8");res.setHeader("Content-Disposition",'attachment; filename="Division_Athletic_Meet_Reference_List.csv"');res.send("\uFEFF"+lines.join("\r\n"));
});
app.get("/api/live", async (_req,res)=>{const [q,v]=await Promise.all([pool.query("SELECT value FROM app_settings WHERE key='live_bulletin'"),pool.query("SELECT file_name,size_bytes,updated_at FROM live_bulletin_video WHERE id=1")]);res.json({...((q.rows[0]?.value)||{title:"Provincial Athletic Meet",subtitle:"Official Live Coverage",venue:"",schedule:"",streamUrl:"",isLive:false}),videoAvailable:!!v.rowCount,videoFileName:v.rows[0]?.file_name||"",videoSize:v.rows[0]?.size_bytes||0,videoUpdatedAt:v.rows[0]?.updated_at||null})});
app.put("/api/live", identify, adminOnly, async (req,res)=>{
 const b=req.body||{},url=String(b.streamUrl||"").trim();
 if(url&&!/^https?:\/\/(www\.)?(facebook\.com|fb\.watch)\//i.test(url))return res.status(400).json({error:"Use a public Facebook video or Facebook Live post URL."});
 const value={title:String(b.title||"Provincial Athletic Meet").slice(0,120),subtitle:String(b.subtitle||"Official Live Coverage").slice(0,180),venue:String(b.venue||"").slice(0,180),schedule:String(b.schedule||"").slice(0,180),streamUrl:url,isLive:!!b.isLive};
 await pool.query("INSERT INTO app_settings(key,value,updated_at) VALUES('live_bulletin',$1::jsonb,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()",[JSON.stringify(value)]);
 await audit(ADMIN,"live-bulletin-updated","settings",null,{isLive:value.isLive,hasStream:!!url});res.json({ok:true,value});
});
// Store the uploaded MP4 in PostgreSQL so it survives Render restarts and deployments.
app.post("/api/live/video", identify, adminOnly, express.raw({type:["video/mp4","application/octet-stream"],limit:"40mb"}), async (req,res)=>{
 const data=req.body;
 if(!Buffer.isBuffer(data)||!data.length)return res.status(400).json({error:"Choose an MP4 video to upload."});
 if(data.length>40*1024*1024)return res.status(413).json({error:"Video must be 40 MB or smaller."});
 const mime=String(req.headers["content-type"]||"");
 if(mime!=="video/mp4"&&mime!=="application/octet-stream")return res.status(415).json({error:"Only MP4 video files are supported."});
 let rawName=String(req.headers["x-file-name"]||"live-bulletin.mp4");try{rawName=decodeURIComponent(rawName)}catch{}const name=rawName.replace(/[^a-zA-Z0-9._-]/g,"_").slice(0,120);
 await pool.query("INSERT INTO live_bulletin_video(id,file_name,mime_type,size_bytes,video_data,updated_at,updated_by) VALUES(1,$1,'video/mp4',$2,$3,now(),$4) ON CONFLICT(id) DO UPDATE SET file_name=EXCLUDED.file_name,mime_type=EXCLUDED.mime_type,size_bytes=EXCLUDED.size_bytes,video_data=EXCLUDED.video_data,updated_at=now(),updated_by=EXCLUDED.updated_by",[name,data.length,data,req.user.email]);
 await audit(ADMIN,"live-video-uploaded","live_bulletin_video","1",{file_name:name,size_bytes:data.length});
 res.json({ok:true,fileName:name,sizeBytes:data.length});
});
app.delete("/api/live/video", identify, adminOnly, async (_req,res)=>{
 const q=await pool.query("DELETE FROM live_bulletin_video WHERE id=1 RETURNING file_name");
 if(q.rowCount)await audit(ADMIN,"live-video-removed","live_bulletin_video","1",{file_name:q.rows[0].file_name});
 res.json({ok:true,removed:!!q.rowCount});
});
app.get("/api/live/video", async (req,res)=>{
 const q=await pool.query("SELECT mime_type,file_name,size_bytes,video_data FROM live_bulletin_video WHERE id=1");
 if(!q.rowCount)return res.status(404).send("No bulletin video uploaded.");
 const row=q.rows[0],data=row.video_data,total=data.length;
 res.setHeader("Content-Type",row.mime_type);res.setHeader("Accept-Ranges","bytes");res.setHeader("Cache-Control","public, max-age=300");res.setHeader("Content-Disposition",'inline; filename="'+row.file_name.replace(/["\\]/g,"")+'"');
 const range=req.headers.range;
 if(range){const match=/^bytes=(\d*)-(\d*)$/.exec(range);if(!match)return res.status(416).end();let start=match[1]?Number(match[1]):Math.max(0,total-Number(match[2]||0));let end=match[2]&&match[1]?Number(match[2]):total-1;if(!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||start<0||end<start||start>=total)return res.status(416).set("Content-Range","bytes */"+total).end();end=Math.min(end,total-1);res.status(206).set("Content-Range","bytes "+start+"-"+end+"/"+total).set("Content-Length",String(end-start+1)).end(data.subarray(start,end+1));return}
 res.setHeader("Content-Length",String(total));res.end(data);
});
app.get("/live",(_req,res)=>res.sendFile(path.join(__dirname,"public","live.html")));
app.get("/login", (_req,res) => res.sendFile(path.join(__dirname,"public","login.html")));
app.get("*", (_req,res) => res.sendFile(path.join(__dirname,"public","index.html")));
app.use((err,_req,res,_next) => { console.error(err); res.status(500).json({error:"An unexpected server error occurred."}); });
const port = Number(process.env.PORT || 10000);
init().then(() => app.listen(port, "0.0.0.0", () => console.log("Provincial Athletic Meet listening on " + port))).catch(e => { console.error("Database initialization failed",e); process.exit(1); });

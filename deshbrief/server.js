const express = require('express');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;
const pool = process.env.DATABASE_URL ? new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false }
}) : null;
const SECRET = process.env.SESSION_SECRET || 'development-only-change-this-secret';
const LANGS = ['en','te','hi','ta','kn','ml','mr','bn','gu','pa','or','ur'];
const CATEGORIES = ['India','World','Sports','Cricket','Tech/AI','Business','Health','Politics','Auto'];
const CATEGORY_ALIASES = new Map([
  ['technology','Tech/AI'],['tech','Tech/AI'],['tech ai','Tech/AI'],['tech/ai','Tech/AI'],
  ['sport','Sports'],['sports','Sports'],['market','Business'],['markets','Business'],
  ['entertainment','India'],['science','Tech/AI'],['opinion','India']
]);
function normalizeCategory(value) {
  const raw=String(value||'India').trim();
  const found=CATEGORIES.find(c=>c.toLowerCase()===raw.toLowerCase());
  return found || CATEGORY_ALIASES.get(raw.toLowerCase()) || 'India';
}
function categorySlug(value) {
  return normalizeCategory(value).toLowerCase().replace('/','-').replace(/[^a-z0-9]+/g,'-');
}


app.use(express.json({limit:'1mb'}));
app.use(express.static(path.join(__dirname,'public')));

// Lightweight per-process rate limits. Use a shared store (e.g. Redis) before
// running multiple instances or relying on this for high-volume production.
const buckets = new Map();
function rateLimit({windowMs=60000,max=60}={}) {
  return (req,res,next) => {
    const key=(req.ip||'unknown')+':'+req.path;
    const now=Date.now(); let b=buckets.get(key);
    if(!b || now>b.reset) b={count:0,reset:now+windowMs};
    b.count++; buckets.set(key,b);
    if(b.count>max) return res.status(429).json({error:'Too many requests. Please try again shortly.'});
    next();
  };
}
app.use('/api/admin/login',rateLimit({windowMs:15*60*1000,max:10}));
app.use('/api/admin/translate',rateLimit({windowMs:60*1000,max:20}));
app.use('/api/admin', (req,res,next) => {
  if(!['POST','PUT','PATCH','DELETE'].includes(req.method)) return next();
  const origin=req.get('origin');
  if(origin) {
    try { if(new URL(origin).host!==req.get('host')) return res.status(403).json({error:'Request origin not allowed'}); }
    catch { return res.status(403).json({error:'Invalid request origin'}); }
  }
  if(req.get('sec-fetch-site')==='cross-site') return res.status(403).json({error:'Cross-site request blocked'});
  next();
});

function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256',SECRET).update(body).digest('base64url');
  return body+'.'+sig;
}
function verify(token) {
  if (!token) return null;
  const [body,sig] = token.split('.');
  if (!body || !sig) return null;
  const expected = crypto.createHmac('sha256',SECRET).update(body).digest();
  let actual; try { actual=Buffer.from(sig,'base64url'); } catch { return null; }
  if (actual.length!==expected.length || !crypto.timingSafeEqual(actual,expected)) return null;
  try { const p=JSON.parse(Buffer.from(body,'base64url').toString()); return p.exp>Date.now()?p:null; } catch { return null; }
}
function auth(req,res,next) {
  const token=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('db_session='));
  const session=verify(token?decodeURIComponent(token.slice(11)):null);
  if (!session) return res.status(401).json({error:'Authentication required'});
  req.admin=session; next();
}
async function dbReady() {
  if (!pool) return;
  await pool.query(`CREATE TABLE IF NOT EXISTS articles(
    id BIGSERIAL PRIMARY KEY, slug TEXT UNIQUE NOT NULL, title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'India', author TEXT NOT NULL DEFAULT 'DeshBrief Desk',
    image_url TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'draft',
    translations JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at TIMESTAMPTZ
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS article_views(
    id BIGSERIAL PRIMARY KEY,
    article_slug TEXT NOT NULL,
    viewed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS newsletter_subscribers(
    id BIGSERIAL PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','unsubscribed')),
    consented_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  // Bring older production databases forward without dropping or rewriting articles.
  await pool.query(`ALTER TABLE articles
    ADD COLUMN IF NOT EXISTS slug TEXT,
    ADD COLUMN IF NOT EXISTS title TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS summary TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS body TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'India',
    ADD COLUMN IF NOT EXISTS author TEXT NOT NULL DEFAULT 'DeshBrief Desk',
    ADD COLUMN IF NOT EXISTS image_url TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'draft',
    ADD COLUMN IF NOT EXISTS translations JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS published_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS keywords TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS hashtags TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS content_blocks JSONB NOT NULL DEFAULT '[]'::jsonb`);
  await pool.query(`CREATE TABLE IF NOT EXISTS article_comments(
    id BIGSERIAL PRIMARY KEY,
    article_id BIGINT NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    comment TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS article_comments_article_status_idx ON article_comments(article_id,status,created_at)`);
  await pool.query(`ALTER TABLE newsletter_subscribers
    ADD COLUMN IF NOT EXISTS unsubscribe_token_hash TEXT`);
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS newsletter_unsubscribe_token_hash_idx
    ON newsletter_subscribers(unsubscribe_token_hash) WHERE unsubscribe_token_hash IS NOT NULL`);
  await pool.query(`CREATE INDEX IF NOT EXISTS newsletter_subscribers_status_idx
    ON newsletter_subscribers(status, consented_at DESC)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS article_views_slug_viewed_idx ON article_views(article_slug, viewed_at DESC)`);
  await pool.query(`UPDATE articles SET category = CASE
    WHEN LOWER(TRIM(category)) IN ('technology','tech','tech/ai','tech ai','science') THEN 'Tech/AI'
    WHEN LOWER(TRIM(category)) IN ('sport','sports') THEN 'Sports'
    WHEN LOWER(TRIM(category)) IN ('market','markets','business') THEN 'Business'
    WHEN LOWER(TRIM(category)) IN ('entertainment','opinion') THEN 'India'
    WHEN LOWER(TRIM(category)) IN ('india','world','cricket','health','politics','auto') THEN INITCAP(LOWER(TRIM(category)))
    ELSE 'India' END
    WHERE category IS NOT NULL`);
}

function emailEscape(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({
    '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'
  })[ch]);
}
async function sendDeshBriefEmail({to,subject,html,replyTo}) {
  if(!process.env.RESEND_API_KEY) throw new Error('Email delivery is not configured');
  const response=await fetch('https://api.resend.com/emails',{
    method:'POST',
    headers:{
      'Authorization':`Bearer ${process.env.RESEND_API_KEY}`,
      'Content-Type':'application/json'
    },
    body:JSON.stringify({
      from:'DeshBrief <newsletter@send.deshbriefnews.com>',
      to:Array.isArray(to)?to:[to],
      subject,
      html,
      ...(replyTo?{reply_to:replyTo}:{})
    }),
    signal:AbortSignal.timeout(12000)
  });
  const data=await response.json().catch(()=>({}));
  if(!response.ok) {
    console.error('Resend email failed:',response.status,data?.message||data?.name||'Unknown error');
    throw new Error('Email could not be sent right now');
  }
  return data;
}

function slugify(s){return String(s||'').toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,90)||'story';}

function xmlEscape(value) {
  return String(value ?? '').replace(/[<>&'\"]/g, ch => ({
    '<':'&lt;', '>':'&gt;', '&':'&amp;', "'":'&apos;', '"':'&quot;'
  })[ch]);
}

// IndexNow: discover the public key file in /public and notify participating engines.
let indexNowKeyCache=null;
function getIndexNowKey() {
  if(indexNowKeyCache) return indexNowKeyCache;
  const fs=require('fs');
  const publicDir=path.join(__dirname,'public');
  const keyFile=fs.readdirSync(publicDir).find(name=>/^[a-f0-9]{8,128}\\.txt$/i.test(name));
  if(!keyFile) return null;
  const key=keyFile.slice(0,-4);
  try {
    const contents=fs.readFileSync(path.join(publicDir,keyFile),'utf8').trim();
    if(contents!==key) { console.warn('IndexNow key filename/content mismatch'); return null; }
    indexNowKeyCache=key; return key;
  } catch { return null; }
}
async function notifyIndexNow(urls) {
  const key=getIndexNowKey();
  if(!key || !Array.isArray(urls) || !urls.length) return;
  const host=new URL(process.env.SITE_URL || 'https://deshbriefnews.com').host;
  const keyLocation=`${(process.env.SITE_URL || 'https://deshbriefnews.com').replace(/\/$/,'')}/${key}.txt`;
  const payload={host,key,keyLocation,urlList:[...new Set(urls)].slice(0,10000)};
  try {
    const response=await fetch('https://api.indexnow.org/indexnow',{
      method:'POST',headers:{'Content-Type':'application/json; charset=utf-8'},body:JSON.stringify(payload),
      signal:AbortSignal.timeout(8000)
    });
    if(!response.ok && response.status!==202) console.warn('IndexNow notification returned',response.status);
    else console.log('IndexNow accepted',payload.urlList.length,'URL(s)');
  } catch(error) { console.warn('IndexNow notification failed:',error.message); }
}
function articleUrl(slug) {
  return `${(process.env.SITE_URL || 'https://deshbriefnews.com').replace(/\/$/,'')}/article/${encodeURIComponent(slug)}`;
}

// Public XML sitemap: homepage plus published articles only (never drafts).
app.get('/sitemap.xml', async (_req, res) => {
  const siteUrl = (process.env.SITE_URL || 'https://deshbriefnews.com').replace(/\/$/, '');
  try {
    const today=new Date().toISOString().slice(0,10);
    const urls = [
      '/', '/weather', '/about', '/contact', '/privacy',
      ...CATEGORIES.map(category=>'/category/'+categorySlug(category))
    ].map(route=>({loc:siteUrl+route,lastmod:today}));
    if (pool) {
      const { rows } = await pool.query(`
        SELECT slug, COALESCE(published_at, updated_at, created_at) AS modified_at
        FROM articles
        WHERE status = 'published'
        ORDER BY COALESCE(published_at, created_at) DESC
      `);
      for (const article of rows) {
        const loc = siteUrl + '/article/' + encodeURIComponent(article.slug);
        const date = article.modified_at ? new Date(article.modified_at) : null;
        urls.push({ loc, lastmod: date && !Number.isNaN(date.getTime()) ? date.toISOString().slice(0, 10) : null });
      }
    }
    const entries = urls.map(item => `  <url>\n    <loc>${xmlEscape(item.loc)}</loc>${item.lastmod ? `\n    <lastmod>${item.lastmod}</lastmod>` : ''}\n  </url>`).join('\n');
    res.status(200).type('application/xml').send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${entries}\n</urlset>\n`);
  } catch (error) {
    console.error('Sitemap generation failed:', error.message);
    res.status(503).type('text/plain').send('Sitemap temporarily unavailable');
  }
});


app.get('/news-sitemap.xml', async (_req, res) => {
  const siteUrl = (process.env.SITE_URL || 'https://deshbriefnews.com').replace(/\/$/, '');
  try {
    if (!pool) return res.status(200).type('application/xml').send('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:news="http://www.google.com/schemas/sitemap-news/0.9"></urlset>');
    const { rows } = await pool.query(`SELECT slug,title,published_at FROM articles WHERE status='published' AND published_at >= NOW() - INTERVAL '2 days' ORDER BY published_at DESC LIMIT 1000`);
    const entries = rows.map(a => `  <url>\n    <loc>${xmlEscape(siteUrl + '/article/' + encodeURIComponent(a.slug))}</loc>\n    <news:news><news:publication><news:name>DeshBrief</news:name><news:language>en</news:language></news:publication><news:publication_date>${new Date(a.published_at).toISOString()}</news:publication_date><news:title>${xmlEscape(a.title)}</news:title></news:news>\n  </url>`).join('\n');
    res.status(200).type('application/xml').send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:news="http://www.google.com/schemas/sitemap-news/0.9">\n${entries}\n</urlset>\n`);
  } catch (error) {
    console.error('News sitemap generation failed:', error.message);
    res.status(503).type('text/plain').send('News sitemap temporarily unavailable');
  }
});

app.get('/ads.txt',(_req,res)=>{
  const publisher=String(process.env.ADSENSE_CLIENT||'').match(/^ca-pub-(\d+)$/)?.[1];
  if(!publisher) return res.status(200).type('text/plain').send('');
  res.type('text/plain').send(`google.com, pub-${publisher}, DIRECT, f08c47fec0942fa0\n`);
});
app.get('/api/public/ads',(_req,res)=>{
  res.set('Cache-Control','public, max-age=300').json({client:process.env.ADSENSE_CLIENT||'',slots:{home:process.env.ADSENSE_SLOT_HOME||'',category:process.env.ADSENSE_SLOT_CATEGORY||'',articleTop:process.env.ADSENSE_SLOT_ARTICLE_TOP||'',articleMiddle:process.env.ADSENSE_SLOT_ARTICLE_MIDDLE||''}});
});
app.get('/health',async(_req,res)=>{
  try { if(pool) await pool.query('SELECT 1'); res.json({status:'ok',app:'DeshBrief',database:pool?'connected':'not_configured'}); }
  catch(e){res.status(503).json({status:'error',database:'unavailable'});}
});
function azureConfigured() {
  return !!(process.env.AZURE_TRANSLATOR_KEY && process.env.AZURE_TRANSLATOR_REGION);
}
function googleConfigured() {
  return !!process.env.GOOGLE_TRANSLATE_API_KEY;
}
function translationConfigured() {
  return azureConfigured() || googleConfigured();
}
async function translateText(text, source, target) {
  if (!text) return '';
  if (azureConfigured()) {
    const endpoint=(process.env.AZURE_TRANSLATOR_ENDPOINT || 'https://api.cognitive.microsofttranslator.com/').replace(/\/$/,'');
    const url=new URL(endpoint + '/translate');
    url.searchParams.set('api-version','3.0');
    if (source) url.searchParams.set('from',source);
    url.searchParams.append('to',target);
    const response=await fetch(url,{
      method:'POST',
      headers:{
        'Ocp-Apim-Subscription-Key':process.env.AZURE_TRANSLATOR_KEY,
        'Ocp-Apim-Subscription-Region':process.env.AZURE_TRANSLATOR_REGION,
        'Content-Type':'application/json'
      },
      body:JSON.stringify([{Text:String(text)}])
    });
    const data=await response.json().catch(()=>null);
    if(!response.ok) {
      const detail=data?.error?.message || data?.message || 'Azure Translator request failed';
      throw Error(detail);
    }
    const translated=data?.[0]?.translations?.[0]?.text;
    if(typeof translated!=='string') throw Error('Azure Translator returned an unexpected response');
    return translated;
  }
  if (googleConfigured()) {
    const response=await fetch(`https://translation.googleapis.com/language/translate/v2?key=${encodeURIComponent(process.env.GOOGLE_TRANSLATE_API_KEY)}`,{
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({q:text,source:source||'en',target,format:'text'})
    });
    const data=await response.json().catch(()=>null);
    if(!response.ok) throw Error(data?.error?.message||'Google Translate request failed');
    return data?.data?.translations?.[0]?.translatedText || '';
  }
  throw Error('Translation is not configured. Add Azure Translator credentials in the hosting environment.');
}
app.get('/api/config',(_req,res)=>res.json({languages:LANGS,categories:CATEGORIES,translationConfigured:translationConfigured()}));

// Newsletter signups are stored in PostgreSQL and receive a welcome email through Resend.
app.post('/api/newsletter/subscribe',rateLimit({windowMs:60*60*1000,max:5}),async(req,res)=>{
  if(!pool) return res.status(503).json({error:'Newsletter signups are temporarily unavailable'});
  const email=String(req.body?.email||'').trim().toLowerCase();
  const consent=req.body?.consent===true;
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length>254)
    return res.status(400).json({error:'Enter a valid email address'});
  if(!consent) return res.status(400).json({error:'Please confirm that you agree to receive DeshBrief newsletter updates'});
  try {
    const existing=await pool.query('SELECT id,status FROM newsletter_subscribers WHERE email=$1',[email]);
    const unsubscribeToken=crypto.randomBytes(32).toString('hex');
    const tokenHash=crypto.createHash('sha256').update(unsubscribeToken).digest('hex');
    await pool.query(`INSERT INTO newsletter_subscribers(email,status,consented_at,updated_at,unsubscribe_token_hash)
      VALUES($1,'active',NOW(),NOW(),$2)
      ON CONFLICT(email) DO UPDATE SET status='active',consented_at=NOW(),updated_at=NOW(),unsubscribe_token_hash=$2`,[email,tokenHash]);
    let message='Thank you. Your email has been added to the DeshBrief newsletter list.';
    if(!existing.rows[0] || existing.rows[0].status!=='active') {
      try {
        const unsubscribeUrl=`https://deshbriefnews.com/newsletter/unsubscribe?token=${unsubscribeToken}`;
        await sendDeshBriefEmail({
          to:email,
          subject:'Welcome to the DeshBrief newsletter',
          html:`<div style="font-family:Arial,sans-serif;max-width:600px;margin:auto;color:#202124;line-height:1.6"><h1 style="color:#d92730">Welcome to DeshBrief</h1><p>Thank you for subscribing. You’ll receive important headlines and concise news updates from DeshBrief.</p><p>Independent journalism. Clear context. A wider view.</p><p style="font-size:12px;color:#666">You can unsubscribe at any time using <a href="${unsubscribeUrl}">this one-click unsubscribe link</a>.</p><p><a href="https://deshbriefnews.com">Visit DeshBrief</a></p></div>`
        });
        message='Thank you for subscribing. A welcome email is on its way.';
      } catch(emailError) {
        console.error('Newsletter welcome email could not be delivered:',emailError.message);
        message='Your subscription was saved, but the welcome email could not be sent. Please try again later if you do not receive it.';
      }
    }
    res.status(201).json({ok:true,message});
  } catch(error) {
    console.error('Newsletter signup failed:',error.message);
    res.status(500).json({error:'Could not save your subscription. Please try again later.'});
  }
});

// Reader contact form: send enquiries to the configured newsroom admin email.
app.post('/api/contact',rateLimit({windowMs:60*60*1000,max:5}),async(req,res)=>{
  const name=String(req.body?.name||'').trim().slice(0,100);
  const email=String(req.body?.email||'').trim().toLowerCase().slice(0,254);
  const subject=String(req.body?.subject||'General enquiry').trim().slice(0,160);
  const message=String(req.body?.message||'').trim().slice(0,5000);
  if(name.length<2) return res.status(400).json({error:'Please enter your name'});
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return res.status(400).json({error:'Please enter a valid email address'});
  if(message.length<10) return res.status(400).json({error:'Please enter a message of at least 10 characters'});
  if(!process.env.ADMIN_EMAIL) return res.status(503).json({error:'Contact email is not configured'});
  try {
    await sendDeshBriefEmail({
      to:process.env.ADMIN_EMAIL,
      replyTo:email,
      subject:`DeshBrief contact: ${subject}`,
      html:`<div style="font-family:Arial,sans-serif;line-height:1.6;color:#202124"><h2>New message from DeshBrief contact form</h2><p><strong>Name:</strong> ${emailEscape(name)}</p><p><strong>Email:</strong> ${emailEscape(email)}</p><p><strong>Subject:</strong> ${emailEscape(subject)}</p><hr><p style="white-space:pre-wrap">${emailEscape(message)}</p></div>`
    });
    res.status(200).json({ok:true,message:'Thank you for contacting DeshBrief. Your message has been sent.'});
  } catch(error) {
    console.error('Contact form email failed:',error.message);
    res.status(502).json({error:'Your message could not be sent right now. Please try again later.'});
  }
});
app.get('/api/articles',async(req,res)=>{
  if(!pool) return res.json({articles:[]});
  try {
    const category=String(req.query.category||'').trim();
    const canonical=category?normalizeCategory(category):'';
    const params=canonical?[canonical]:[];
    const where=canonical ? `AND LOWER(TRIM(category))=LOWER(TRIM($1))` : '';
    const {rows}=await pool.query(`SELECT id,slug,title,summary,category,author,image_url,created_at,published_at
      FROM articles WHERE status='published' ${where}
      ORDER BY COALESCE(published_at,created_at) DESC`,params);
    res.json({articles:rows});
  } catch(e){console.error('Public articles query failed:',e.message);res.status(500).json({error:'Could not load articles. Please check the Render database logs.'});}
});
// Trending stories are ranked by recorded article views from the last 7 days.
app.get('/api/articles/trending',async(req,res)=>{
  if(!pool) return res.json({articles:[]});
  try {
    const limit=Math.min(10,Math.max(1,Number.parseInt(req.query.limit,10)||5));
    const {rows}=await pool.query(`
      SELECT a.id,a.slug,a.title,a.summary,a.category,a.author,a.image_url,a.created_at,a.published_at,
             COUNT(v.id)::int AS views
      FROM articles a
      JOIN article_views v ON v.article_slug=a.slug
      WHERE a.status='published' AND v.viewed_at >= NOW() - INTERVAL '7 days'
      GROUP BY a.id
      ORDER BY views DESC, COALESCE(a.published_at,a.created_at) DESC
      LIMIT $1
    `,[limit]);
    res.json({articles:rows});
  } catch(e){ console.error('Trending articles failed:',e.message); res.status(500).json({error:'Could not load trending articles'}); }
});
app.post('/api/articles/:slug/view',async(req,res)=>{
  if(!pool) return res.status(503).json({error:'Database is not configured'});
  try {
    const {rowCount}=await pool.query(`INSERT INTO article_views(article_slug)
      SELECT slug FROM articles WHERE slug=$1 AND status='published'`,[req.params.slug]);
    if(!rowCount) return res.status(404).json({error:'Article not found'});
    res.status(202).json({ok:true});
  } catch(e){ console.error('Article view recording failed:',e.message); res.status(500).json({error:'Could not record article view'}); }
});
app.get('/api/articles/:slug',async(req,res)=>{
  if(!pool) return res.status(503).json({error:'Database is not configured yet'});
  try {
    const {rows}=await pool.query(`SELECT * FROM articles
      WHERE LOWER(TRIM(slug))=LOWER(TRIM($1)) AND LOWER(TRIM(status))='published'
      LIMIT 1`,[req.params.slug]);
    if(!rows[0]) return res.status(404).json({error:'Article not found or not published'});
    res.json({article:rows[0]});
  } catch(e){console.error('Public article query failed:',e.message);res.status(500).json({error:'Could not load article'});}
});

// DeshBrief Markets — EODHD server-side integration.
// Keep EODHD_API_TOKEN private in Render. Public clients only call /api/markets/*.
const marketCache = new Map();
const MARKET_UNIVERSE = [
  {symbol:'RELIANCE.NSE',name:'Reliance Industries',sector:'Energy'},
  {symbol:'TCS.NSE',name:'Tata Consultancy Services',sector:'Information Technology'},
  {symbol:'HDFCBANK.NSE',name:'HDFC Bank',sector:'Financial Services'},
  {symbol:'ICICIBANK.NSE',name:'ICICI Bank',sector:'Financial Services'},
  {symbol:'INFY.NSE',name:'Infosys',sector:'Information Technology'},
  {symbol:'BHARTIARTL.NSE',name:'Bharti Airtel',sector:'Telecommunication'},
  {symbol:'ITC.NSE',name:'ITC',sector:'Consumer Goods'},
  {symbol:'SBIN.NSE',name:'State Bank of India',sector:'Financial Services'},
  {symbol:'LT.NSE',name:'Larsen & Toubro',sector:'Industrials'},
  {symbol:'HINDUNILVR.NSE',name:'Hindustan Unilever',sector:'Consumer Goods'},
  {symbol:'BAJFINANCE.NSE',name:'Bajaj Finance',sector:'Financial Services'},
  {symbol:'MARUTI.NSE',name:'Maruti Suzuki',sector:'Automotive'},
  {symbol:'SUNPHARMA.NSE',name:'Sun Pharmaceutical',sector:'Healthcare'},
  {symbol:'TATAMOTORS.NSE',name:'Tata Motors',sector:'Automotive'},
  {symbol:'TATASTEEL.NSE',name:'Tata Steel',sector:'Materials'},
  {symbol:'AXISBANK.NSE',name:'Axis Bank',sector:'Financial Services'},
  {symbol:'WIPRO.NSE',name:'Wipro',sector:'Information Technology'},
  {symbol:'ONGC.NSE',name:'ONGC',sector:'Energy'},
  {symbol:'NTPC.NSE',name:'NTPC',sector:'Utilities'},
  {symbol:'POWERGRID.NSE',name:'Power Grid Corporation',sector:'Utilities'}
];
const MARKET_INDICES = [
  {symbol:process.env.EODHD_NIFTY_SYMBOL||'NIFTY.INDX',name:'NIFTY 50',region:'India'},
  {symbol:process.env.EODHD_SENSEX_SYMBOL||'SENSEX.INDX',name:'SENSEX',region:'India'},
  {symbol:process.env.EODHD_SP500_SYMBOL||'GSPC.INDX',name:'S&P 500',region:'United States'},
  {symbol:process.env.EODHD_NASDAQ_SYMBOL||'NDX.INDX',name:'NASDAQ 100',region:'United States'},
  {symbol:process.env.EODHD_DOW_SYMBOL||'DJI.INDX',name:'Dow Jones',region:'United States'}
];
function marketCached(key, ttlMs, loader) {
  const cached=marketCache.get(key);
  if(cached && cached.expires>Date.now()) return Promise.resolve(cached.value);
  return loader().then(value=>{marketCache.set(key,{value,expires:Date.now()+ttlMs});return value;});
}
async function eodhdRequest(endpoint, params={}) {
  const token=process.env.EODHD_API_TOKEN;
  if(!token) { const e=new Error('Market data API is not configured. Add EODHD_API_TOKEN in Render.'); e.status=503; throw e; }
  const url=new URL('https://eodhd.com/api/'+endpoint.replace(/^\//,''));
  url.searchParams.set('api_token',token); url.searchParams.set('fmt','json');
  Object.entries(params).forEach(([k,v])=>{if(v!==undefined&&v!==null)url.searchParams.set(k,typeof v==='object'?JSON.stringify(v):String(v));});
  const response=await fetch(url,{headers:{'Accept':'application/json'},signal:AbortSignal.timeout(14000)});
  const data=await response.json().catch(()=>null);
  if(!response.ok || data?.error) {
    const msg=String(data?.message||data?.error||`EODHD returned HTTP ${response.status}`).slice(0,240);
    const e=new Error(response.status===401?'EODHD rejected the API token. Check EODHD_API_TOKEN.':response.status===403?'Your EODHD plan does not include this dataset or exchange. Check plan access and ticker coverage.':response.status===429?'EODHD API rate limit reached. Please retry after the provider reset.':msg);
    e.status=response.status||502; throw e;
  }
  return data;
}
function marketNumber(value){const n=Number(value);return Number.isFinite(n)?n:null;}
function normalizeMarketQuote(q, fallback={}) {
  if(!q || typeof q!=='object') return null;
  const price=marketNumber(q.close??q.price??q.adjusted_close);
  if(price===null) return null;
  const change=marketNumber(q.change??q.refund_1d);
  const changePct=marketNumber(q.change_p??q.refund_1d_p);
  return {symbol:q.code&&q.exchange?`${q.code}.${q.exchange}`:(q.code||fallback.symbol||''),name:q.name||fallback.name||q.code||fallback.symbol||'Instrument',price,change,changePct,volume:marketNumber(q.volume??q.avgvol_1d),currency:q.currency_symbol||q.currency||'INR',asOf:q.timestamp||q.date||q.last_day_data_date||null,source:'EODHD'};
}
async function getMarketQuote(symbol, fallback={}) {
  try { const data=await eodhdRequest(`real-time/${encodeURIComponent(symbol)}`); const quote=normalizeMarketQuote(data,fallback); if(quote) return quote; }
  catch(error) { /* Fall back to the latest completed daily bar below. */ }
  try {
    const from=new Date(Date.now()-10*86400000).toISOString().slice(0,10);
    const rows=await eodhdRequest(`eod/${encodeURIComponent(symbol)}`,{from,period:'d'});
    if(Array.isArray(rows)&&rows.length){const last=rows[rows.length-1],prev=rows.length>1?rows[rows.length-2]:null;const close=marketNumber(last.adjusted_close??last.close);const prior=prev?marketNumber(prev.adjusted_close??prev.close):null;if(close!==null)return {symbol,name:fallback.name||symbol,price:close,change:prior===null?null:close-prior,changePct:prior===null||!prior?null:((close-prior)/prior)*100,volume:marketNumber(last.volume),currency:'INR',asOf:last.date||null,source:'EODHD',delayed:true};}
  } catch(error) { return {unavailable:true,symbol,name:fallback.name||symbol,error:error.message}; }
  return {unavailable:true,symbol,name:fallback.name||symbol,error:'No quote or daily history is available for this symbol.'};
}
app.get('/api/markets/config',(_req,res)=>res.json({configured:!!process.env.EODHD_API_TOKEN,provider:'EODHD',currency:'INR',refreshSeconds:300,coverageNote:'Market data availability, delay and exchange coverage depend on your EODHD subscription and instrument entitlements.'}));
app.get('/api/markets/overview',rateLimit({windowMs:60*1000,max:30}),async(_req,res)=>{
  try {
    const data=await marketCached('overview-v1',5*60*1000,async()=>{
      const indexResults=await Promise.all(MARKET_INDICES.map(x=>getMarketQuote(x.symbol,x)));
      let screener=[];
      try { const raw=await eodhdRequest('screener',{filters:[['exchange','=','nse']],sort:'market_capitalization.desc',limit:100,offset:0}); screener=Array.isArray(raw?.data)?raw.data:(Array.isArray(raw)?raw:[]); }
      catch(error){ console.warn('EODHD NSE screener unavailable:',error.message); }
      const stocks=screener.map(x=>normalizeMarketQuote(x,{name:x.name,symbol:x.code+'.'+(x.exchange||'NSE')})).filter(Boolean).map((q,i)=>({...q,sector:screener[i]?.sector||'Other',industry:screener[i]?.industry||''}));
      const gainers=[...stocks].filter(x=>x.changePct!==null).sort((a,b)=>b.changePct-a.changePct).slice(0,10);
      const losers=[...stocks].filter(x=>x.changePct!==null).sort((a,b)=>a.changePct-b.changePct).slice(0,10);
      const mostActive=[...stocks].filter(x=>x.volume!==null).sort((a,b)=>b.volume-a.volume).slice(0,10);
      const sectorsMap=new Map(); stocks.forEach(x=>{const key=x.sector||'Other';const v=sectorsMap.get(key)||{sector:key,total:0,count:0};if(x.changePct!==null){v.total+=x.changePct;v.count++;}sectorsMap.set(key,v);});
      const sectors=[...sectorsMap.values()].filter(x=>x.count).map(x=>({sector:x.sector,changePct:x.total/x.count,stocks:x.count})).sort((a,b)=>b.changePct-a.changePct);
      return {indices:indexResults.filter(x=>x&&!x.unavailable).map((x)=>({...x,region:MARKET_INDICES.find(i=>i.symbol===x.symbol)?.region||'Global'})),indexUnavailable:indexResults.filter(x=>x?.unavailable),gainers,losers,mostActive,sectors,universeCount:stocks.length,deliveryAvailable:false,updatedAt:new Date().toISOString(),dataDate:stocks[0]?.asOf||null};
    });
    if(!process.env.EODHD_API_TOKEN) return res.status(503).json({error:'Market data API is not configured. Add EODHD_API_TOKEN in Render.',provider:'EODHD'});
    res.set('Cache-Control','public, max-age=60, stale-while-revalidate=240').json(data);
  } catch(error){console.error('Markets overview failed:',error.message);res.status(error.status||502).json({error:error.message||'Market data is temporarily unavailable.'});}
});
app.get('/api/markets/search',rateLimit({windowMs:60*1000,max:30}),async(req,res)=>{
  const q=String(req.query.q||'').trim().slice(0,60);
  if(q.length<2) return res.json({results:[]});
  try {
    const data=await marketCached('search:'+q.toLowerCase(),10*60*1000,()=>eodhdRequest(`search/${encodeURIComponent(q)}`,{limit:12}));
    const rows=Array.isArray(data)?data:[];
    res.json({results:rows.filter(x=>String(x.exchange||'').toUpperCase()==='NSE').slice(0,10).map(x=>({symbol:`${x.Code||x.code}.NSE`,name:x.Name||x.name||x.Code||x.code,exchange:x.Exchange||x.exchange,currency:x.Currency||x.currency||'INR',type:x.Type||x.type||'Equity'}))});
  } catch(error){res.status(error.status||502).json({error:error.message});}
});
app.get('/api/markets/watchlist',rateLimit({windowMs:60*1000,max:30}),async(req,res)=>{
  const symbols=String(req.query.symbols||'').split(',').map(x=>x.trim().toUpperCase()).filter(x=>/^[A-Z0-9&_-]{1,24}\.(NSE|BSE|US|LSE|NASDAQ|NYSE)$/.test(x)).slice(0,12);
  if(!symbols.length) return res.json({quotes:[]});
  try {
    const quotes=await Promise.all(symbols.map(symbol=>marketCached('quote:'+symbol,60*1000,()=>getMarketQuote(symbol,{symbol,name:symbol.split('.')[0]}))));
    res.json({quotes:quotes.filter(x=>x&&!x.unavailable)});
  } catch(error){res.status(error.status||502).json({error:error.message});}
});
app.get('/api/markets/ipos',rateLimit({windowMs:60*1000,max:20}),async(_req,res)=>{
  try { const today=new Date().toISOString().slice(0,10), later=new Date(Date.now()+1000*60*60*24*90).toISOString().slice(0,10);
    const rows=await marketCached('ipos:'+today,30*60*1000,()=>eodhdRequest('calendar/ipos',{from:today,to:later}));
    res.json({items:Array.isArray(rows)?rows:[]});
  } catch(error){res.status(error.status||502).json({error:error.message});}
});
app.get('/api/markets/corporate-actions',rateLimit({windowMs:60*1000,max:20}),async(_req,res)=>{
  try { const today=new Date().toISOString().slice(0,10), later=new Date(Date.now()+1000*60*60*24*90).toISOString().slice(0,10);
    const [dividends,splits]=await Promise.all([
      marketCached('dividends:'+today,30*60*1000,()=>eodhdRequest('calendar/dividends',{from:today,to:later})),
      marketCached('splits:'+today,30*60*1000,()=>eodhdRequest('calendar/splits',{from:today,to:later}))
    ]);
    res.json({dividends:Array.isArray(dividends)?dividends:[],splits:Array.isArray(splits)?splits:[]});
  } catch(error){res.status(error.status||502).json({error:error.message});}
});
app.get('/api/markets/monthly-returns',rateLimit({windowMs:60*1000,max:20}),async(req,res)=>{
  try {
    const symbols=String(req.query.symbols||'NIFTY.INDX,SENSEX.INDX').split(',').map(x=>x.trim()).filter(x=>/^[A-Z0-9&_-]{1,24}\.(INDX|NSE|BSE|US)$/.test(x)).slice(0,8);
    const from=new Date();from.setMonth(from.getMonth()-12);const start=from.toISOString().slice(0,10),end=new Date().toISOString().slice(0,10);
    const series=await Promise.all(symbols.map(async symbol=>{try{const rows=await marketCached('monthly:'+symbol,30*60*1000,()=>eodhdRequest(`eod/${encodeURIComponent(symbol)}`,{from:start,to:end,period:'m'}));const values=Array.isArray(rows)?rows:[];return {symbol,values:values.map((r,i)=>({date:r.date,close:marketNumber(r.adjusted_close??r.close),returnPct:i?(((Number(r.adjusted_close??r.close)/Number(values[i-1].adjusted_close??values[i-1].close))-1)*100):null}))};}catch(error){return {symbol,error:error.message,values:[]};}}));
    res.json({series});
  } catch(error){res.status(error.status||502).json({error:error.message});}
});

// Gemini-powered article summaries. API keys remain server-side in Render.
const quickReadCache = new Map();
app.post('/api/articles/:slug/quick-read',rateLimit({windowMs:60*1000,max:8}),async(req,res)=>{
  const apiKey=process.env.GEMINI_API_KEY;
  if(!apiKey) return res.status(503).json({error:'AI summaries are temporarily unavailable.'});
  if(!pool) return res.status(503).json({error:'Article service is temporarily unavailable.'});
  const slug=String(req.params.slug||'').slice(0,180);
  const cached=quickReadCache.get(slug);
  if(cached && cached.expires>Date.now()) return res.json(cached.data);
  try {
    const {rows}=await pool.query(`SELECT title,summary,body,content_blocks FROM articles WHERE slug=$1 AND status='published'`,[slug]);
    const article=rows[0];
    if(!article) return res.status(404).json({error:'Article not found'});
    const blocksText=(value)=>{
      if(value==null) return '';
      if(typeof value==='string') { try{return blocksText(JSON.parse(value));}catch{return value;} }
      if(Array.isArray(value)) return value.map(blocksText).join('\n');
      if(typeof value==='object') return Object.entries(value).filter(([k])=>['text','content','title','caption','heading'].includes(k)).map(([,v])=>blocksText(v)).join('\n');
      return '';
    };
    const source=[article.summary,article.body,blocksText(article.content_blocks)].filter(Boolean).join('\n\n').replace(/\s+/g,' ').slice(0,14000);
    if(source.trim().length<80) return res.status(422).json({error:'There is not enough article text to create a useful summary.'});
    const prompt=`You are the DeshBrief newsroom's article summarizer. Summarize ONLY the supplied article. Do not add outside facts, assumptions, advice, or invented details. Preserve names, dates, numbers and qualifications accurately. Write in clear, neutral English for a general Indian audience. Return valid JSON with exactly these fields: {"overview":"A concise 2-3 sentence summary","keyPoints":["3 to 5 concise factual bullet points"]}. Article title: ${article.title}\n\nArticle text:\n${source}`;
    const apiResponse=await fetch('https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent',{
      method:'POST',headers:{'Content-Type':'application/json','x-goog-api-key':apiKey},
      body:JSON.stringify({contents:[{parts:[{text:prompt}]}],generationConfig:{temperature:0.2,maxOutputTokens:700,responseMimeType:'application/json'}}),
      signal:AbortSignal.timeout(25000)
    });
    const result=await apiResponse.json().catch(()=>({}));
    if(!apiResponse.ok){console.error('Gemini Quick Read API error:',apiResponse.status,JSON.stringify(result).slice(0,800));if(apiResponse.status===429)return res.status(503).json({error:'Gemini API quota reached. Check Google AI Studio usage and billing, or wait for the quota reset.'});if(apiResponse.status===401||apiResponse.status===403)return res.status(503).json({error:'The Gemini API key is invalid or does not have permission. Check GEMINI_API_KEY in Render.'});if(apiResponse.status===400||apiResponse.status===404)return res.status(502).json({error:'The configured Gemini model is unavailable. Set GEMINI_MODEL to a model enabled for your API key.'});return res.status(502).json({error:'The AI summary service could not respond. Please try again later.'});}
    const raw=result.candidates?.[0]?.content?.parts?.map(p=>p.text||'').join('').trim();
    if(!raw) return res.status(502).json({error:'The AI returned an empty summary. Please try again.'});
    let parsed;try{parsed=JSON.parse(raw.replace(/^```(?:json)?\s*/i,'').replace(/\s*```$/,''));}catch{return res.status(502).json({error:'The AI returned an unreadable summary. Please try again.'});}
    const data={overview:String(parsed.overview||'').slice(0,900),keyPoints:Array.isArray(parsed.keyPoints)?parsed.keyPoints.map(x=>String(x).slice(0,320)).filter(Boolean).slice(0,5):[]};
    if(!data.overview || !data.keyPoints.length) return res.status(502).json({error:'The AI summary was incomplete. Please try again.'});
    quickReadCache.set(slug,{data,expires:Date.now()+6*60*60*1000});
    res.json(data);
  } catch(error){console.error('Quick Read generation failed:',error.message);res.status(502).json({error:'Could not generate the AI summary right now. Please try again later.'});}
});

// Reader comments are private until approved by an administrator.
app.post('/api/articles/:slug/comments',rateLimit({windowMs:10*60*1000,max:5}),async(req,res)=>{
  if(!pool) return res.status(503).json({error:'Comments are temporarily unavailable'});
  const name=String(req.body?.name||'').trim().slice(0,80);
  const email=String(req.body?.email||'').trim().toLowerCase().slice(0,254);
  const comment=String(req.body?.comment||'').trim().slice(0,3000);
  if(name.length<2) return res.status(400).json({error:'Please enter your name'});
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return res.status(400).json({error:'Please enter a valid email address'});
  if(comment.length<3) return res.status(400).json({error:'Please enter a comment'});
  try {
    const {rows}=await pool.query(`INSERT INTO article_comments(article_id,name,email,comment)
      SELECT id,$2,$3,$4 FROM articles WHERE slug=$1 AND status='published' RETURNING id`,[req.params.slug,name,email,comment]);
    if(!rows[0]) return res.status(404).json({error:'Article not found'});
    res.status(201).json({ok:true,message:'Thank you. Your comment has been sent for review.'});
  } catch(error) { console.error('Comment submission failed:',error.message); res.status(500).json({error:'Could not submit your comment'}); }
});
app.get('/api/articles/:slug/comments',async(req,res)=>{
  if(!pool) return res.json({comments:[]});
  try {
    const {rows}=await pool.query(`SELECT c.id,c.name,c.comment,c.created_at FROM article_comments c
      JOIN articles a ON a.id=c.article_id WHERE a.slug=$1 AND a.status='published' AND c.status='approved'
      ORDER BY c.created_at ASC LIMIT 100`,[req.params.slug]);
    res.json({comments:rows});
  } catch(error) { console.error('Comments load failed:',error.message); res.status(500).json({error:'Could not load comments'}); }
});

app.post('/api/admin/login',async(req,res)=>{
  const email=String(req.body.email||'').trim().toLowerCase();
  const password=String(req.body.password||'');
  if(!process.env.ADMIN_EMAIL || (!process.env.ADMIN_PASSWORD && !process.env.ADMIN_PASSWORD_HASH)) return res.status(503).json({error:'Set ADMIN_EMAIL and ADMIN_PASSWORD_HASH (recommended) in hosting environment first'});
  let passwordOk=false;
  if(process.env.ADMIN_PASSWORD_HASH) {
    try { passwordOk=await bcrypt.compare(password,process.env.ADMIN_PASSWORD_HASH); } catch {}
  } else {
    const a=Buffer.from(password), b=Buffer.from(process.env.ADMIN_PASSWORD);
    passwordOk=a.length===b.length && crypto.timingSafeEqual(a,b);
  }
  const ok=email===process.env.ADMIN_EMAIL.toLowerCase() && passwordOk;
  if(!ok) return res.status(401).json({error:'Incorrect email or password'});
  const token=sign({email,exp:Date.now()+8*60*60*1000});
  res.setHeader('Set-Cookie',`db_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${process.env.NODE_ENV==='production'?'; Secure':''}`);
  res.json({ok:true,email});
});
app.post('/api/admin/logout',(req,res)=>{res.setHeader('Set-Cookie','db_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');res.json({ok:true});});
app.get('/api/admin/me',auth,(req,res)=>res.json({email:req.admin.email}));
app.get('/api/admin/stats',auth,async(_req,res)=>{
  if(!pool) return res.status(503).json({error:'Configure DATABASE_URL'});
  try {
    const {rows}=await pool.query(`SELECT
      (SELECT COUNT(*)::int FROM articles) AS total_articles,
      (SELECT COUNT(*)::int FROM articles WHERE status='published') AS published_articles,
      (SELECT COUNT(*)::int FROM articles WHERE status='draft') AS draft_articles,
      (SELECT COUNT(*)::int FROM article_views WHERE viewed_at >= NOW()-INTERVAL '7 days') AS views_7d,
      (SELECT COUNT(*)::int FROM newsletter_subscribers WHERE status='active') AS active_subscribers`);
    res.json(rows[0]);
  } catch(error) { console.error('Admin stats failed:',error.message); res.status(500).json({error:'Could not load dashboard statistics'}); }
});

app.get('/api/admin/comments',auth,async(_req,res)=>{
  if(!pool) return res.status(503).json({error:'Configure DATABASE_URL'});
  try { const {rows}=await pool.query(`SELECT c.*,a.title AS article_title,a.slug FROM article_comments c JOIN articles a ON a.id=c.article_id ORDER BY CASE c.status WHEN 'pending' THEN 0 ELSE 1 END,c.created_at DESC LIMIT 500`); res.json({comments:rows}); }
  catch(error) { console.error('Admin comments failed:',error.message); res.status(500).json({error:'Could not load comments'}); }
});
app.patch('/api/admin/comments/:id',auth,async(req,res)=>{
  if(!pool) return res.status(503).json({error:'Configure DATABASE_URL'});
  const status=['approved','rejected','pending'].includes(req.body?.status)?req.body.status:null;
  if(!status) return res.status(400).json({error:'Invalid comment status'});
  try { const result=await pool.query('UPDATE article_comments SET status=$2 WHERE id=$1',[req.params.id,status]); if(!result.rowCount)return res.status(404).json({error:'Comment not found'}); res.json({ok:true}); }
  catch(error) { console.error('Comment moderation failed:',error.message); res.status(500).json({error:'Could not update comment'}); }
});
app.delete('/api/admin/comments/:id',auth,async(req,res)=>{
  if(!pool) return res.status(503).json({error:'Configure DATABASE_URL'});
  try { const result=await pool.query('DELETE FROM article_comments WHERE id=$1',[req.params.id]); if(!result.rowCount)return res.status(404).json({error:'Comment not found'}); res.json({ok:true}); }
  catch(error) { res.status(500).json({error:'Could not delete comment'}); }
});

app.get('/api/admin/articles',auth,async(req,res)=>{
  if(!pool) return res.status(503).json({error:'Configure DATABASE_URL'});
  const {rows}=await pool.query('SELECT * FROM articles ORDER BY updated_at DESC LIMIT 200');res.json({articles:rows});
});

app.get('/api/admin/newsletter',auth,async(_req,res)=>{
  if(!pool) return res.status(503).json({error:'Configure DATABASE_URL'});
  try {
    const {rows}=await pool.query(`SELECT id,email,status,consented_at
      FROM newsletter_subscribers ORDER BY consented_at DESC LIMIT 2000`);
    res.json({subscribers:rows});
  } catch(error) {
    console.error('Newsletter list failed:',error.message);
    res.status(500).json({error:'Could not load newsletter subscribers'});
  }
});
app.get('/api/admin/newsletter/export.csv',auth,async(_req,res)=>{
  if(!pool) return res.status(503).send('Database is not configured');
  try {
    const {rows}=await pool.query(`SELECT email,consented_at FROM newsletter_subscribers
      WHERE status='active' ORDER BY consented_at ASC`);
    const csv=['email,subscribed_at',...rows.map(row=>`"${String(row.email).replace(/"/g,'""')}","${new Date(row.consented_at).toISOString()}"`)].join('\r\n');
    res.setHeader('Content-Type','text/csv; charset=utf-8');
    res.setHeader('Content-Disposition','attachment; filename="deshbrief-newsletter-subscribers.csv"');
    res.send(csv);
  } catch(error) {
    console.error('Newsletter export failed:',error.message);
    res.status(500).send('Could not export newsletter subscribers');
  }
});
app.delete('/api/admin/newsletter/:id',auth,async(req,res)=>{
  if(!pool) return res.status(503).json({error:'Configure DATABASE_URL'});
  try {
    const result=await pool.query('DELETE FROM newsletter_subscribers WHERE id=$1',[req.params.id]);
    if(!result.rowCount) return res.status(404).json({error:'Subscriber not found'});
    res.json({ok:true});
  } catch(error) {
    console.error('Newsletter delete failed:',error.message);
    res.status(500).json({error:'Could not remove subscriber'});
  }
});
app.post('/api/admin/articles',auth,async(req,res)=>{
  if(!pool) return res.status(503).json({error:'Configure DATABASE_URL'});
  const d=req.body||{}; if(!String(d.title||'').trim()) return res.status(400).json({error:'Title is required'});
  const slug=slugify(d.slug||d.title);
  try {
    const {rows}=await pool.query(`INSERT INTO articles(slug,title,summary,body,category,author,image_url,status,translations,published_at,keywords,hashtags,content_blocks)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,CASE WHEN $8='published' THEN NOW() ELSE NULL END,$10,$11,$12::jsonb)
      RETURNING *`,[slug,d.title,d.summary||'',d.body||'',normalizeCategory(d.category),d.author||'DeshBrief Desk',d.image_url||'',d.status==='published'?'published':'draft',JSON.stringify(d.translations||{}),String(d.keywords||'').slice(0,2000),String(d.hashtags||'').slice(0,1000),JSON.stringify(Array.isArray(d.content_blocks)?d.content_blocks.slice(0,100):[])]);
    res.status(201).json({article:rows[0]});
  } catch(e){res.status(400).json({error:e.code==='23505'?'That article URL already exists':'Could not save article'});}
});
app.put('/api/admin/articles/:id',auth,async(req,res)=>{
  if(!pool) return res.status(503).json({error:'Configure DATABASE_URL'});
  const d=req.body||{};
  try {
    const previous=await pool.query('SELECT slug FROM articles WHERE id=$1',[req.params.id]);
    const {rows}=await pool.query(`UPDATE articles SET title=$2,slug=$3,summary=$4,body=$5,category=$6,author=$7,image_url=$8,status=$9,
      translations=$10::jsonb,keywords=$11,hashtags=$12,content_blocks=$13::jsonb,updated_at=NOW(),published_at=CASE WHEN $9='published' THEN COALESCE(published_at,NOW()) ELSE NULL END
      WHERE id=$1 RETURNING *`,[req.params.id,d.title,slugify(d.slug||d.title),d.summary||'',d.body||'',normalizeCategory(d.category),d.author||'DeshBrief Desk',d.image_url||'',d.status==='published'?'published':'draft',JSON.stringify(d.translations||{}),String(d.keywords||'').slice(0,2000),String(d.hashtags||'').slice(0,1000),JSON.stringify(Array.isArray(d.content_blocks)?d.content_blocks.slice(0,100):[])]);
    if(!rows[0]) return res.status(404).json({error:'Article not found'});
    res.json({article:rows[0]});
  } catch(e){res.status(400).json({error:'Could not update article; check that the URL slug is unique'});}
});
app.delete('/api/admin/articles/:id',auth,async(req,res)=>{
  if(!pool) return res.status(503).json({error:'Configure DATABASE_URL'});
  const found=await pool.query('SELECT slug FROM articles WHERE id=$1',[req.params.id]);
  await pool.query('DELETE FROM articles WHERE id=$1',[req.params.id]);
  if(found.rows[0]) notifyIndexNow([articleUrl(found.rows[0].slug)]);
  res.json({ok:true});
});
app.post('/api/admin/articles/:id/translate',auth,async(req,res)=>{
  if(!pool) return res.status(503).json({error:'Configure DATABASE_URL'});
  const targets=Array.isArray(req.body?.targets)?req.body.targets.filter(x=>LANGS.includes(x)&&x!=='en'):[];
  if(!targets.length) return res.status(400).json({error:'Choose at least one target language'});
  if(!translationConfigured()) return res.status(503).json({error:'Translation is not configured. Add AZURE_TRANSLATOR_KEY and AZURE_TRANSLATOR_REGION to Render.'});
  const found=await pool.query('SELECT id,title,summary,body,translations FROM articles WHERE id=$1',[req.params.id]);
  if(!found.rows[0]) return res.status(404).json({error:'Article not found'});
  const article=found.rows[0], translations=article.translations||{}, errors=[];
  for(const target of targets) {
    try {
      translations[target]={
        title:await translateText(article.title,'en',target),
        summary:await translateText(article.summary,'en',target),
        body:await translateText(article.body,'en',target),
        reviewed:false,
        translatedAt:new Date().toISOString()
      };
    } catch(e) { errors.push({language:target,error:e.message}); }
  }
  await pool.query('UPDATE articles SET translations=$2::jsonb,updated_at=NOW() WHERE id=$1',[article.id,JSON.stringify(translations)]);
  res.json({ok:true,translations,errors});
});

app.post('/api/admin/translate',auth,async(req,res)=>{
  const {text,source='en',target}=req.body||{};
  if(!text||!LANGS.includes(target)||target==='en') return res.status(400).json({error:'Provide text and a supported target language'});
  if(!translationConfigured()) return res.status(503).json({error:'Translation is not configured. Add AZURE_TRANSLATOR_KEY and AZURE_TRANSLATOR_REGION to Render.'});
  try {
    const translatedText=await translateText(text,source,target);
    res.json({translatedText});
  } catch(e){
    console.error('Translation request failed:',e.message);
    res.status(502).json({error:e.message||'Translation service could not be reached'});
  }
});

app.get('/newsletter/unsubscribe',async(req,res)=>{
  const token=String(req.query.token||'');
  if(!/^[a-f0-9]{64}$/.test(token) || !pool) {
    return res.status(400).send('<!doctype html><html lang="en"><meta charset="utf-8"><title>Unsubscribe | DeshBrief</title><body style="font:16px Arial,sans-serif;max-width:620px;margin:70px auto;padding:20px"><h1>Unable to process this link</h1><p>This unsubscribe link is invalid or unavailable. Please contact DeshBrief for help.</p><p><a href="https://deshbriefnews.com">Return to DeshBrief</a></p></body></html>');
  }
  try {
    const tokenHash=crypto.createHash('sha256').update(token).digest('hex');
    const result=await pool.query(`UPDATE newsletter_subscribers
      SET status='unsubscribed',updated_at=NOW(),unsubscribe_token_hash=NULL
      WHERE unsubscribe_token_hash=$1 RETURNING email`,[tokenHash]);
    const content=result.rowCount
      ? '<h1>You’re unsubscribed</h1><p>Your email address has been removed from the DeshBrief newsletter list. You will not receive further newsletter emails unless you subscribe again.</p>'
      : '<h1>Link already used or invalid</h1><p>This unsubscribe link has already been used or is no longer valid.</p>';
    return res.status(200).send(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Newsletter preferences | DeshBrief</title><body style="font:16px/1.6 Arial,sans-serif;max-width:620px;margin:70px auto;padding:20px;color:#202124"><div style="color:#d92730;font-weight:800;font-size:28px">DeshBrief</div>${content}<p><a href="https://deshbriefnews.com">Return to DeshBrief</a></p></body></html>`);
  } catch(error) {
    console.error('Newsletter unsubscribe failed:',error.message);
    return res.status(500).send('<!doctype html><html lang="en"><meta charset="utf-8"><title>Unsubscribe | DeshBrief</title><body style="font:16px Arial,sans-serif;max-width:620px;margin:70px auto;padding:20px"><h1>Something went wrong</h1><p>Please try again later or contact DeshBrief for help.</p></body></html>');
  }
});

app.get('/admin',(_req,res)=>res.sendFile(path.join(__dirname,'public','admin.html')));
app.get('/article/:slug',async(req,res)=>{
  const fs=require('fs');
  const sendReader=async(article)=>{
    try {
      let page=await fs.promises.readFile(path.join(__dirname,'public','article.html'),'utf8');
      const escapeHtml=value=>String(value??'').replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
      const escapeAttr=value=>escapeHtml(value);
      const plainText=value=>String(value??'').replace(/<br\s*\/?\s*>/gi,'\n').replace(/<\/(?:p|div|h[1-6]|li|blockquote|section)>/gi,'\n\n').replace(/<[^>]*>/g,'').replace(/&nbsp;/gi,' ').replace(/&amp;/gi,'&').replace(/&lt;/gi,'<').replace(/&gt;/gi,'>').replace(/&quot;/gi,'\"').replace(/&#39;/gi,"'").trim();
      const renderFallbackBody=article=>{
        const blocks=Array.isArray(article?.content_blocks)?article.content_blocks:[];
        const rendered=[];
        for(const block of blocks){
          if(!block||typeof block!=='object') continue;
          const type=block.type||'paragraph';
          if(type==='heading'&&String(block.text||'').trim()) rendered.push(`<h2>${escapeHtml(block.text)}</h2>`);
          else if(type==='image'&&/^https?:\/\//i.test(String(block.url||''))) rendered.push(`<figure class="content-block"><img src="${escapeAttr(block.url)}" alt="${escapeAttr(block.text||'Article image')}" loading="lazy">${block.text?`<figcaption>${escapeHtml(block.text)}</figcaption>`:''}</figure>`);
          else if(type==='link'&&/^https?:\/\//i.test(String(block.url||''))) rendered.push(`<p><a href="${escapeAttr(block.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(block.text||block.url)}</a></p>`);
          else if(type==='youtube') rendered.push(`<p>${escapeHtml(block.text||'Video')}</p>`);
          else { const text=plainText(block.html||block.text||''); if(text) rendered.push(`<p>${escapeHtml(text).replace(/\n/g,'<br>')}</p>`); }
        }
        if(!rendered.length){const text=plainText(article?.body||'');if(text) rendered.push(...text.split(/\n{2,}/).map(part=>part.trim()).filter(Boolean).map(part=>`<p>${escapeHtml(part).replace(/\n/g,'<br>')}</p>`));}
        return rendered.length?rendered.join(''):'<p class="db-article-content-unavailable">The article has been published, but its full story text is not available in the saved article record. Please contact the DeshBrief newsroom.</p>';
      };
      const title=article?.title||'DeshBrief — Latest News and Updates';
      const description=article?.summary||'Read the latest news and updates on DeshBrief.';
      const canonical=`https://${req.get('host')}/article/${encodeURIComponent(req.params.slug)}`;
      let imageUrl=String(article?.image_url||'').trim();
      if(imageUrl && imageUrl.startsWith('/')) imageUrl=`https://${req.get('host')}${imageUrl}`;
      const meta=[
        `<link rel="canonical" href="${escapeAttr(canonical)}">`,
        `<meta name="description" content="${escapeAttr(description)}">`,
        `<meta property="og:type" content="article">`,
        `<meta property="og:site_name" content="DeshBrief">`,
        `<meta property="og:title" content="${escapeAttr(title)}">`,
        `<meta property="og:description" content="${escapeAttr(description)}">`,
        `<meta property="og:url" content="${escapeAttr(canonical)}">`,
        imageUrl?`<meta property="og:image" content="${escapeAttr(imageUrl)}"><meta property="og:image:alt" content="${escapeAttr(title)}">`:'',
        `<meta name="twitter:card" content="${imageUrl?'summary_large_image':'summary'}">`,
        `<meta name="twitter:title" content="${escapeAttr(title)}">`,
        `<meta name="twitter:description" content="${escapeAttr(description)}">`,
        imageUrl?`<meta name="twitter:image" content="${escapeAttr(imageUrl)}">`:''
      ].filter(Boolean).join('\n');
      const articleJson=article?JSON.stringify(article).replace(/</g,'\\u003c').replace(/>/g,'\\u003e').replace(/&/g,'\\u0026').replace(/\u2028/g,'\\u2028').replace(/\u2029/g,'\\u2029'):'';
      const bootstrap=articleJson?`<script id=\"db-article-bootstrap\" type=\"application/json\">${articleJson}</script>`:'';
      if(article){
        const articleText=plainText([article.summary||'',article.body||'',JSON.stringify(article.content_blocks||[])].join(' '));
        const readMinutes=Math.max(1,Math.ceil((articleText.match(/[\p{L}\p{N}]+(?:['’.-][\p{L}\p{N}]+)*/gu)||[]).length/200));
        const articleLink=`https://${req.get('host')}/article/${encodeURIComponent(req.params.slug)}`;
        const fallback=`<p class=\"tag\">${escapeHtml(article.category||'News')}</p>
          <h1 class=\"title\">${escapeHtml(article.title||'')}</h1>
          <div class=\"db-article-meta-actions\">
            <div class=\"db-article-meta\">
              <div class=\"db-article-byline\"><strong>Author:</strong> ${escapeHtml(article.author||'DeshBrief Editorial Desk')} <span class=\"meta-sep\">|</span> ${escapeHtml(article.category||'News')} <span class=\"meta-sep\">|</span> ${escapeHtml(article.published_at||article.created_at||'')}</div>
              <div class=\"db-read-time\"><strong>Read Time:</strong> ${readMinutes} min</div>
            </div>
            <div class=\"db-article-action-row\">
              <a class=\"db-google-favorites\" href=\"https://www.google.com/preferences/favorites?q=${encodeURIComponent('https://deshbriefnews.com')}\" target=\"_blank\" rel=\"noopener noreferrer\"><span class=\"db-google-g\">G</span><span>Add to favorites</span></a>
              <a class=\"db-article-share-fallback\" href=\"https://wa.me/?text=${encodeURIComponent((article.title||'DeshBrief')+' '+articleLink)}\" target=\"_blank\" rel=\"noopener noreferrer\">↗ Share</a>
              <button class=\"db-copy-article-link\" type=\"button\" onclick=\"navigator.clipboard&&navigator.clipboard.writeText(location.href).then(()=>this.textContent='Copied').catch(()=>prompt('Copy article link',location.href))\">Copy link</button>
            </div>
          </div>
          ${article.image_url&&/^https?:\/\//i.test(String(article.image_url))?`<img class=\"hero\" src=\"${escapeAttr(article.image_url)}\" alt=\"${escapeAttr(article.title||'')}\">`:''}
          ${article.summary?`<p class=\"db-article-summary\">${escapeHtml(article.summary)}</p>`:''}
          <div class=\"body\">${renderFallbackBody(article)}</div>`;
        page=page.replace('<main class=\"wrap\" id=\"article\">Loading article…</main>',`<main class=\"wrap\" id=\"article\">${fallback}</main>`);
      } else {
        const missing=`<section class=\"db-article-load-error\"><h1>We’re retrieving this story</h1><p>The article record could not be found in the published-news feed. Please refresh or return to the latest headlines.</p><p><a href=\"/\">Return to DeshBrief home</a></p><button type=\"button\" onclick=\"location.reload()\">Try again</button></section>`;
        page=page.replace('<main class=\"wrap\" id=\"article\">Loading article…</main>',`<main class=\"wrap\" id=\"article\">${missing}</main>`);
      }
      page=page.replace('</head>',`${meta}\n${bootstrap}\n</head>`);
      res.set('Cache-Control','public, max-age=60');
      res.type('html').send(page);
    } catch(error) {
      console.error('Article metadata rendering failed:',error.message);
      res.sendFile(path.join(__dirname,'public','article.html'));
    }
  };
  if(!pool) return sendReader(null);
  try {
    // Match slugs case-insensitively and tolerate historical status casing.
    // The public homepage only links published stories; this prevents a casing
    // mismatch from producing an empty reader page for an otherwise live story.
    let result=await pool.query(
      "SELECT * FROM articles WHERE LOWER(slug)=LOWER($1) AND LOWER(TRIM(status))='published' LIMIT 1",
      [req.params.slug]
    );
    if(!result.rows[0]) {
      // Some older records may contain leading/trailing whitespace in the slug.
      result=await pool.query(
        "SELECT * FROM articles WHERE LOWER(TRIM(slug))=LOWER(TRIM($1)) AND LOWER(TRIM(status))='published' LIMIT 1",
        [req.params.slug]
      );
    }
    return sendReader(result.rows[0]||null);
  } catch(error) {
    console.error('Article metadata lookup failed:',error.message);
    try {
      let page=await require('fs').promises.readFile(path.join(__dirname,'public','article.html'),'utf8');
      const message='We could not retrieve this story from the newsroom database. Please refresh in a moment or return to the latest news.';
      const safe=message.replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
      page=page.replace('<main class="wrap" id="article">Loading article…</main>',
        `<main class="wrap" id="article"><section class="db-article-load-error"><h1>Article temporarily unavailable</h1><p>${safe}</p><p><a href="/">Return to DeshBrief home</a></p><button type="button" onclick="location.reload()">Try again</button></section></main>`);
      res.status(503).type('html').send(page);
    } catch(renderError) {
      console.error('Article error page rendering failed:',renderError.message);
      res.status(503).send('Article temporarily unavailable. Please try again.');
    }
  }
});
app.get('/category/:category',(_req,res)=>res.sendFile(path.join(__dirname,'public','category.html')));
app.get('/weather',(_req,res)=>res.sendFile(path.join(__dirname,'public','weather.html')));
app.get('/markets',(_req,res)=>res.sendFile(path.join(__dirname,'public','markets.html')));
app.get('/about',(_req,res)=>res.sendFile(path.join(__dirname,'public','about.html')));
app.get('/contact',(_req,res)=>res.sendFile(path.join(__dirname,'public','contact.html')));
app.get('/privacy',(_req,res)=>res.sendFile(path.join(__dirname,'public','privacy.html')));
// Friendly aliases for every reader-support and policy page used in the footer.
app.get('/cookie-policy',(_req,res)=>res.sendFile(path.join(__dirname,'public','cookie-policy.html')));
app.get('/terms',(_req,res)=>res.sendFile(path.join(__dirname,'public','terms.html')));
app.get('/support',(_req,res)=>res.sendFile(path.join(__dirname,'public','support.html')));
app.get('/pricing',(_req,res)=>res.sendFile(path.join(__dirname,'public','pricing.html')));
app.get('/refund-policy',(_req,res)=>res.sendFile(path.join(__dirname,'public','refund-policy.html')));
app.get('/sitemap',(_req,res)=>res.redirect(301,'/sitemap.xml'));
app.get('*',(_req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));

dbReady().then(()=>app.listen(PORT,()=>console.log(`DeshBrief listening on ${PORT}`)))
  .catch(err=>{console.error('Database initialization failed:',err.message);process.exit(1);});

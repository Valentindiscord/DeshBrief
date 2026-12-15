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

// Razorpay reader-support checkout. Keep the Key Secret exclusively in Render
// environment variables; it is never sent to the browser.
function razorpayConfigured() {
  return Boolean(process.env.RAZORPAY_KEY_ID && process.env.RAZORPAY_KEY_SECRET);
}
function razorpayAuthHeader() {
  return 'Basic ' + Buffer.from(
    process.env.RAZORPAY_KEY_ID + ':' + process.env.RAZORPAY_KEY_SECRET
  ).toString('base64');
}
app.get('/api/support/config', (_req, res) => {
  if (!razorpayConfigured()) {
    return res.status(503).json({ configured: false, error: 'Payments are being configured. Please try again later.' });
  }
  res.json({ configured: true, keyId: process.env.RAZORPAY_KEY_ID });
});
app.post('/api/support/create-order', rateLimit({windowMs:60*1000,max:12}), async (req, res) => {
  if (!razorpayConfigured()) {
    return res.status(503).json({ error: 'Payments are not configured yet. Please try again later.' });
  }
  const amount = Number(req.body && req.body.amount);
  if (!Number.isSafeInteger(amount) || amount < 50 || amount > 100000) {
    return res.status(400).json({ error: 'Choose an amount between ₹50 and ₹1,00,000.' });
  }
  try {
    const receipt = 'db_support_' + Date.now() + '_' + crypto.randomBytes(4).toString('hex');
    const response = await fetch('https://api.razorpay.com/v1/orders', {
      method: 'POST',
      headers: {
        'Authorization': razorpayAuthHeader(),
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        amount: amount * 100,
        currency: 'INR',
        receipt,
        notes: { purpose: 'Voluntary one-time reader support for DeshBrief' }
      }),
      signal: AbortSignal.timeout(15000)
    });
    const order = await response.json().catch(() => ({}));
    if (!response.ok || !order.id) {
      console.error('Razorpay order creation failed:', response.status, order.error?.description || 'Unknown error');
      return res.status(502).json({ error: 'We could not start checkout. Please try again.' });
    }
    res.json({ orderId: order.id, amount: order.amount, currency: order.currency, keyId: process.env.RAZORPAY_KEY_ID });
  } catch (error) {
    console.error('Razorpay order creation error:', error.message);
    res.status(502).json({ error: 'Payment service is temporarily unavailable. Please try again.' });
  }
});
app.post('/api/support/verify-payment', rateLimit({windowMs:60*1000,max:20}), async (req, res) => {
  if (!razorpayConfigured()) {
    return res.status(503).json({ error: 'Payments are not configured.' });
  }
  const paymentId = String(req.body?.razorpay_payment_id || '');
  const orderId = String(req.body?.razorpay_order_id || '');
  const signature = String(req.body?.razorpay_signature || '');
  if (!/^pay_[A-Za-z0-9]+$/.test(paymentId) || !/^order_[A-Za-z0-9]+$/.test(orderId) || !/^[a-f0-9]{64}$/i.test(signature)) {
    return res.status(400).json({ error: 'The payment response was incomplete. Please contact support if money was deducted.' });
  }
  try {
    const expected = crypto.createHmac('sha256', process.env.RAZORPAY_KEY_SECRET)
      .update(orderId + '|' + paymentId).digest();
    const received = Buffer.from(signature, 'hex');
    if (received.length !== expected.length || !crypto.timingSafeEqual(received, expected)) {
      return res.status(400).json({ error: 'Payment verification failed. Please contact support if money was deducted.' });
    }
    const auth = razorpayAuthHeader();
    const [paymentResponse, orderResponse] = await Promise.all([
      fetch('https://api.razorpay.com/v1/payments/' + encodeURIComponent(paymentId), {
        headers: { 'Authorization': auth }, signal: AbortSignal.timeout(12000)
      }),
      fetch('https://api.razorpay.com/v1/orders/' + encodeURIComponent(orderId), {
        headers: { 'Authorization': auth }, signal: AbortSignal.timeout(12000)
      })
    ]);
    const payment = await paymentResponse.json().catch(() => ({}));
    const order = await orderResponse.json().catch(() => ({}));
    if (!paymentResponse.ok || !orderResponse.ok ||
        payment.order_id !== orderId || order.id !== orderId ||
        payment.amount !== order.amount || payment.currency !== order.currency) {
      return res.status(400).json({ error: 'We could not confirm the payment details. Please contact support before trying again.' });
    }
    if (payment.status === 'captured') {
      return res.json({ verified: true, status: 'captured', paymentId });
    }
    if (payment.status === 'authorized') {
      return res.json({ verified: true, status: 'authorized', paymentId, message: 'Your payment is authorised and awaiting capture confirmation.' });
    }
    return res.status(402).json({ error: 'The payment has not been captured. If money was deducted, please contact support with your payment reference.' });
  } catch (error) {
    console.error('Razorpay verification error:', error.message);
    res.status(502).json({ error: 'We could not confirm the payment status right now. Please contact support with your payment reference.' });
  }
});

// Baseline browser security headers. CSP is intentionally not forced here because
// the current site relies on inline scripts and approved third-party widgets.
app.use((req,res,next)=>{
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Referrer-Policy','strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options','SAMEORIGIN');
  res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');
  if(req.secure || req.headers['x-forwarded-proto']==='https'){
    res.setHeader('Strict-Transport-Security','max-age=31536000');
  }
  next();
});
// Keep static assets available, but let the server render the homepage route below.
app.use(express.static(path.join(__dirname,'public'), { index: false }));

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
    // Do not claim that static pages changed on every sitemap request.
    // Omit lastmod for pages without a reliable per-page modification timestamp.
    const staticRoutes = [
      '/', '/weather', '/about', '/contact', '/privacy', '/editorial-policy', '/disclaimer',
      '/cookie-policy.html', '/support.html', '/pricing.html', '/terms.html', '/refund-policy.html',
      ...CATEGORIES.map(category=>'/category/'+categorySlug(category))
    ];
    const urls = staticRoutes.map(route=>({loc:siteUrl+route,lastmod:null}));
    if (pool) {
      const { rows } = await pool.query(`
        SELECT slug, COALESCE(updated_at, published_at, created_at) AS modified_at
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
    const {rows}=await pool.query(`SELECT * FROM articles WHERE slug=$1 AND status='published'`,[req.params.slug]);
    if(!rows[0]) return res.status(404).json({error:'Article not found'});
    res.json({article:rows[0]});
  } catch(e){console.error('Public article query failed:',e.message);res.status(500).json({error:'Could not load article'});}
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

// Server-render public story links so search crawlers can discover articles from
// the homepage and category pages without depending on client-side JavaScript.
const htmlEscape = value => String(value ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;').replace(/'/g,'&#39;');
const publicArticleSelect = `SELECT id,slug,title,summary,category,author,image_url,created_at,published_at
  FROM articles WHERE status='published'`;
async function getPublicArticles(category='') {
  if (!pool) return [];
  const params = category ? [normalizeCategory(category)] : [];
  const filter = category ? ` AND LOWER(TRIM(category))=LOWER(TRIM($1))` : '';
  const { rows } = await pool.query(`${publicArticleSelect}${filter} ORDER BY COALESCE(published_at,created_at) DESC LIMIT 100`, params);
  return rows;
}
function renderArticleCards(rows, categoryPage=false) {
  if (!rows.length) return `<div class="empty">${categoryPage ? 'There are no published stories in this section yet.' : 'No published articles yet. New stories will appear here when the newsroom publishes them.'}</div>`;
  return rows.map(article => {
    const href = `/article/${encodeURIComponent(article.slug)}`;
    const title = htmlEscape(article.title);
    const summary = htmlEscape(article.summary || '');
    const category = htmlEscape(article.category || 'News');
    const author = htmlEscape(article.author || 'DeshBrief Editorial Desk');
    const dateValue = article.published_at || article.created_at;
    const date = dateValue && !Number.isNaN(new Date(dateValue).getTime()) ? new Date(dateValue).toISOString().slice(0,10) : '';
    const image = article.image_url && /^https?:\/\//i.test(article.image_url)
      ? `<a href="${href}"><img src="${htmlEscape(article.image_url)}" loading="lazy" alt="${title}"></a>` : '';
    return `<article class="${categoryPage ? 'item' : 'article'}">${image}<div class="tag">${category}</div><${categoryPage ? 'h2' : 'h3'}><a href="${href}">${title}</a></${categoryPage ? 'h2' : 'h3'}><p>${summary}</p><div class="meta">${author}${date ? ` · ${date}` : ''}</div></article>`;
  }).join('');
}
function setPageSeo(page, {title, description, canonical}) {
  const cleanDescription = String(description || '').replace(/\s+/g, ' ').trim().slice(0, 160);
  const tags = `<meta name="description" content="${htmlEscape(cleanDescription)}"><link rel="canonical" href="${htmlEscape(canonical)}"><meta property="og:site_name" content="DeshBrief"><meta property="og:title" content="${htmlEscape(title)}"><meta property="og:description" content="${htmlEscape(cleanDescription)}"><meta property="og:url" content="${htmlEscape(canonical)}"><meta name="twitter:card" content="summary"><meta name="twitter:title" content="${htmlEscape(title)}"><meta name="twitter:description" content="${htmlEscape(cleanDescription)}">`;
  page = page.replace(/<title>[\s\S]*?<\/title>/i, `<title>${htmlEscape(title)}</title>`);
  page = page.replace(/<meta\s+name=["']description["'][^>]*>/i, '');
  page = page.replace(/<link\s+rel=["']canonical["'][^>]*>/i, '');
  page = page.replace(/<meta\s+property=["']og:(?:site_name|title|description|url)["'][^>]*>/gi, '');
  page = page.replace(/<meta\s+name=["']twitter:(?:card|title|description)["'][^>]*>/gi, '');
  return page.replace('</head>', `${tags}\n</head>`);
}
function seoTitle(text, maxLength = 70) {
  const suffix = ' | DeshBrief';
  const clean = String(text || '').replace(/\s+/g, ' ').trim();
  const available = maxLength - suffix.length;
  return (clean.length > available ? clean.slice(0, available - 1).trimEnd() + '…' : clean) + suffix;
}
function categorySeo(category) {
  const entries = {
    'India': ['India News – Latest National News & Updates', 'Latest India news, national headlines, government updates and important developments from across the country.'],
    'World': ['World News – Latest International News & Updates', 'Latest world news, international headlines, diplomacy and major developments from around the globe.'],
    'Sports': ['Sports News – Latest Sports Updates & Results', 'Latest sports news, match results, tournaments, athlete updates and analysis from India and around the world.'],
    'Cricket': ['Cricket News – Latest Scores, Updates & Analysis', 'Latest cricket news, live score updates, match reports, series coverage and expert analysis.'],
    'Tech/AI': ['Technology & AI News – Latest Tech Updates', 'Latest technology and artificial intelligence news, product updates, innovations and digital trends.'],
    'Business': ['Business News – Markets, Economy & Finance', 'Latest business news, Indian markets, global economy, companies, finance and corporate developments.'],
    'Health': ['Health News – Latest Health & Wellness Updates', 'Latest health news, medical developments, wellness information and public health updates.'],
    'Politics': ['Politics News – Latest Political Updates', 'Latest political news, policy decisions, elections, parliament and government developments.'],
    'Auto': ['Automobile News – Latest Cars, Bikes & EV Updates', 'Latest automobile news, car and bike launches, electric vehicles, reviews and industry updates.']
  };
  const [title, description] = entries[category] || [`${category} News – Latest Updates`, `Latest ${category.toLowerCase()} news, reporting and analysis from DeshBrief.`];
  return { title: seoTitle(title), description };
}
app.get('/', async (req,res) => {
  try {
    let page = await require('fs').promises.readFile(path.join(__dirname,'public','index.html'),'utf8');
    const articles = await getPublicArticles();
    page = page.replace('<div id="allArticles" class="articles"><div class="empty">Loading the latest published articles…</div></div>', `<div id="allArticles" class="articles">${renderArticleCards(articles)}</div>`);
    page = setPageSeo(page, {title:'DeshBrief – Latest India News, World News, Business, Sports & Tech', description:'DeshBrief brings you the latest India news, world headlines, business, markets, sports, cricket, technology, AI, health and politics, with independent reporting and analysis.', canonical:'https://deshbriefnews.com/'});
    res.set('Cache-Control','public, max-age=60').type('html').send(page);
  } catch (error) {
    console.error('Homepage server rendering failed:', error.message);
    res.status(503).send('DeshBrief is temporarily unavailable. Please try again shortly.');
  }
});
app.get('/category/:category', async (req,res) => {
  try {
    const requestedSlug = String(req.params.category || '').toLowerCase();
    const category = CATEGORIES.find(item => categorySlug(item) === requestedSlug);
    if (!category) return res.status(404).type('text').send('Category not found');
    const slug = categorySlug(category);
    let page = await require('fs').promises.readFile(path.join(__dirname,'public','category.html'),'utf8');
    const articles = await getPublicArticles(category);
    page = page.replace('<div id="feed" class="feed"><div class="empty">Loading articles…</div></div>', `<div id="feed" class="feed">${renderArticleCards(articles,true)}</div>`);
    page = page.replace('<h1 id="heading">Latest news</h1>', `<h1 id="heading">${htmlEscape(category)} News</h1>`);
    page = page.replace('<span id="crumb">CATEGORY</span>', `<span id="crumb">${htmlEscape(category.toUpperCase())}</span>`);
    const seo = categorySeo(category);
    page = setPageSeo(page, {...seo, canonical:`https://deshbriefnews.com/category/${slug}`});
    res.set('Cache-Control','public, max-age=60').type('html').send(page);
  } catch (error) {
    console.error('Category server rendering failed:', error.message);
    res.status(503).send('This category is temporarily unavailable. Please try again shortly.');
  }
});
app.get('/article/:slug',async(req,res)=>{
  const fs=require('fs');
  const sendReader=async(article)=>{
    try {
      let page=await fs.promises.readFile(path.join(__dirname,'public','article.html'),'utf8');
      const escapeHtml=value=>String(value??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
      const escapeAttr=escapeHtml;
      const articleHeadline=article?.title||'Latest News and Updates';
      const title=seoTitle(articleHeadline, 70);
      const description=String(article?.summary||`Read ${articleHeadline} and the latest news and updates on DeshBrief.`).replace(/\s+/g,' ').trim().slice(0,160);
      const canonical=`https://deshbriefnews.com/article/${encodeURIComponent(req.params.slug)}`;
      // Render readable article text in the initial HTML response. The existing
      // client-side reader still hydrates the page with its full formatting and tools.
      const safeHttpUrl=value=>{try{const u=new URL(String(value||''));return ['http:','https:'].includes(u.protocol)?u.href:''}catch{return ''}};
      const richTextToPlain=value=>String(value||'')
        .replace(/<\s*(script|style)[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi,' ')
        .replace(/<\/(p|div|h[1-6]|li|blockquote|br)\s*>/gi,'\n')
        .replace(/<[^>]*>/g,' ')
        .replace(/&nbsp;/gi,' ').replace(/&amp;/gi,'&').replace(/&lt;/gi,'<').replace(/&gt;/gi,'>').replace(/&quot;/gi,'"').replace(/&#39;|&apos;/gi,"'")
        .replace(/[\t\r ]+/g,' ').replace(/ *\n */g,'\n').trim();
      const renderIndexableBody=()=>{
        const blocks=Array.isArray(article?.content_blocks)?article.content_blocks:[];
        let bodyHtml='';
        if(blocks.length){
          bodyHtml=blocks.map(block=>{
            const type=String(block?.type||'paragraph').toLowerCase();
            const text=richTextToPlain(block?.text||block?.html||'');
            if(type==='heading') return text?`<h2>${escapeHtml(text)}</h2>`:'';
            if(type==='image'){
              const url=safeHttpUrl(block?.url); if(!url)return '';
              return `<figure><img src="${escapeAttr(url)}" alt="${escapeAttr(block?.text||title)}" loading="lazy">${text?`<figcaption>${escapeHtml(text)}</figcaption>`:''}</figure>`;
            }
            if(type==='link'){
              const url=safeHttpUrl(block?.url); return url?`<p><a href="${escapeAttr(url)}" rel="noopener noreferrer">${escapeHtml(text||url)}</a></p>`:'';
            }
            if(type==='youtube'){
              const raw=String(block?.url||''); let videoId='';
              try{const u=new URL(raw);if(u.hostname==='youtu.be')videoId=u.pathname.slice(1);else if(u.hostname.endsWith('youtube.com'))videoId=u.searchParams.get('v')||u.pathname.split('/').filter(Boolean).pop()||'';}catch{}
              return /^[\w-]{11}$/.test(videoId)?`<p><a href="https://www.youtube.com/watch?v=${videoId}">${escapeHtml(text||'Watch the related video')}</a></p>`:'';
            }
            const paragraphs=(text||'').split(/\n+/).map(line=>line.trim()).filter(Boolean);
            return paragraphs.map(line=>`<p>${escapeHtml(line)}</p>`).join('');
          }).join('');
        } else {
          const plain=richTextToPlain(article?.body||'');
          bodyHtml=plain.split(/\n+/).map(line=>line.trim()).filter(Boolean).map(line=>`<p>${escapeHtml(line)}</p>`).join('');
        }
        return bodyHtml;
      };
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
      const articleSchema=article?{
        '@context':'https://schema.org',
        '@type':'NewsArticle',
        headline:articleHeadline,
        description,
        mainEntityOfPage:{'@type':'WebPage','@id':canonical},
        url:canonical,
        ...(imageUrl?{image:[imageUrl]}:{}),
        ...(article.published_at?{datePublished:new Date(article.published_at).toISOString()}:{}),
        ...(article.updated_at?{dateModified:new Date(article.updated_at).toISOString()}:{}),
        author:(()=>{
          const authorName=String(article.author||'DeshBrief Editorial Desk').trim();
          const isEditorialDesk=['DeshBrief Editorial Desk','DeshBrief Desk'].includes(authorName);
          return isEditorialDesk
            ? {'@type':'Organization','name':authorName,'url':'https://deshbriefnews.com/about/'}
            : {'@type':'Person','name':authorName};
        })(),
        publisher:{
          '@type':'Organization',
          name:'DeshBrief',
          logo:{'@type':'ImageObject','url':'https://deshbriefnews.com/android-chrome-512x512.png'}
        },
        ...(article.category?{articleSection:article.category}:{})
      }:null;
      const schemaScript=articleSchema
        ?`<script type="application/ld+json">${JSON.stringify(articleSchema).replace(/</g,'\\u003c')}</script>`
        :'';
      page=page.replace('</head>',`${meta}\n${schemaScript}\n</head>`);
      if(article){
        const bodyHtml=renderIndexableBody();
        const published=article.published_at?new Date(article.published_at):null;
        const publishedLabel=published&&!Number.isNaN(published.getTime())?published.toISOString().slice(0,10):'';
        const imageHtml=imageUrl?`<img class="hero" src="${escapeAttr(imageUrl)}" alt="${escapeAttr(title)}">`:'';
        const initialArticle=`<p class="tag">${escapeHtml(article.category||'News')}</p><h1 class="title">${escapeHtml(title)}</h1><p class="meta">${escapeHtml(article.author||'DeshBrief Editorial Desk')}${publishedLabel?` · ${escapeHtml(publishedLabel)}`:''}</p>${imageHtml}<p class="article-summary">${escapeHtml(description)}</p><div id="articleContent" class="body">${bodyHtml}</div>`;
        page=page.replace('<main class="wrap" id="article">Loading article…</main>',`<main class="wrap" id="article">${initialArticle}</main>`);
      }
      res.set('Cache-Control','public, max-age=60');
      res.type('html').send(page);
    } catch(error) {
      console.error('Article metadata rendering failed:',error.message);
      res.status(500).type('text').send('Article could not be rendered. Please try again shortly.');
    }
  };
  if(!pool) return res.status(404).type('text').send('Article not found');
  try {
    const {rows}=await pool.query("SELECT title,summary,body,content_blocks,keywords,hashtags,image_url,author,category,published_at,updated_at,created_at FROM articles WHERE slug=$1 AND status='published' LIMIT 1",[req.params.slug]);
    if(!rows[0]) return res.status(404).type('text').send('Article not found');
    return sendReader(rows[0]);
  } catch(error) {
    console.error('Article metadata lookup failed:',error.message);
    return res.status(503).type('text').send('Article temporarily unavailable. Please try again shortly.');
  }
});
app.get('/weather',(_req,res)=>res.sendFile(path.join(__dirname,'public','weather.html')));
app.get('/about',(_req,res)=>res.sendFile(path.join(__dirname,'public','about.html')));
app.get('/contact',(_req,res)=>res.sendFile(path.join(__dirname,'public','contact.html')));
app.get('/privacy',(_req,res)=>res.sendFile(path.join(__dirname,'public','privacy.html')));
app.get('/editorial-policy',(_req,res)=>res.sendFile(path.join(__dirname,'public','editorial-policy.html')));
app.get('/disclaimer',(_req,res)=>res.sendFile(path.join(__dirname,'public','disclaimer.html')));
app.get('*',(_req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));

dbReady().then(()=>app.listen(PORT,()=>console.log(`DeshBrief listening on ${PORT}`)))
  .catch(err=>{console.error('Database initialization failed:',err.message);process.exit(1);});

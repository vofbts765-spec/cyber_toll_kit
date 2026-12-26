/* CyberALFA reusable celebration overlay. Reads only the public CMS published document. */
(() => {
  'use strict';
  const SITE_ID = 'cyberToolkit';
  const FIREBASE_CONFIG = {
    apiKey: 'AIzaSyCQ0P7Ph-gYKyD1RhUcHEtd155UpPLslpk',
    authDomain: 'dashboard-dfc4b.firebaseapp.com',
    projectId: 'dashboard-dfc4b',
    storageBucket: 'dashboard-dfc4b.firebasestorage.app',
    messagingSenderId: '573840272334',
    appId: '1:573840272334:web:021236d32f576778f9d99f'
  };
  const DEFAULTS = {
    enabledAll: false,
    sites: { cyberalfa: false, alfaVision: false, webPaths: false, mediaHub: false, alfaChat: false, cyberToolkit: false },
    year: '2027', eyebrow: 'CYBERALFA CELEBRATES', title: 'HAPPY NEW YEAR',
    taglineOne: 'A New Year. New Possibilities.', taglineTwo: 'New Discoveries. New Horizons.',
    duration: 8, fireworks: true
  };
  const clean = (value, fallback, max = 90) => typeof value === 'string' && value.trim() ? value.trim().slice(0, max) : fallback;
  function enabled(config) {
    return config?.enabledAll === true || config?.sites?.[SITE_ID] === true;
  }
  function addStyles() {
    if (document.getElementById('cyberalfa-celebration-style')) return;
    const style = document.createElement('style');
    style.id = 'cyberalfa-celebration-style';
    style.textContent = `
      #cyberalfa-celebration{position:fixed;inset:0;z-index:2147483000;display:grid;place-items:center;overflow:hidden;background:radial-gradient(ellipse at 50% 52%,rgba(15,25,38,.93),rgba(2,5,12,.985) 68%);color:#fff;font-family:Inter,ui-sans-serif,system-ui,sans-serif;opacity:0;pointer-events:none;animation:caCelebrationFade .8s ease forwards;}
      #cyberalfa-celebration.ca-leaving{animation:caCelebrationOut .9s ease forwards;pointer-events:none}
      #cyberalfa-celebration canvas{position:absolute;inset:0;width:100%;height:100%;pointer-events:none}
      #cyberalfa-celebration .ca-copy{position:relative;z-index:2;width:min(94vw,920px);padding:24px;text-align:center;text-shadow:0 5px 32px rgba(0,0,0,.55)}
      #cyberalfa-celebration .ca-eyebrow{font-size:clamp(11px,2vw,16px);font-weight:800;letter-spacing:.28em;color:#b8f7ff;opacity:0;animation:caRise .7s .35s ease forwards}
      #cyberalfa-celebration .ca-year{margin:12px 0 0;font-size:clamp(76px,19vw,190px);line-height:.95;font-weight:950;letter-spacing:-.075em;background:linear-gradient(120deg,#fff 5%,#8deaff 35%,#ffe78a 68%,#ff9acb 95%);-webkit-background-clip:text;background-clip:text;color:transparent;filter:drop-shadow(0 0 28px rgba(116,216,255,.35));opacity:0;transform:translateY(24px) scale(.88);animation:caPop .85s 1.05s cubic-bezier(.2,.8,.2,1) forwards}
      #cyberalfa-celebration .ca-title{margin:12px 0 0;font-size:clamp(24px,6vw,62px);font-weight:950;letter-spacing:.045em;line-height:1.05;opacity:0;animation:caRise .8s 1.75s ease forwards}
      #cyberalfa-celebration .ca-taglines{margin:22px auto 0;display:grid;gap:7px;font-size:clamp(12px,2vw,18px);letter-spacing:.06em;color:#d7e8f7;opacity:0;animation:caRise .8s 2.35s ease forwards}
      #cyberalfa-celebration .ca-spark{position:absolute;width:5px;height:5px;border-radius:50%;background:#fff;box-shadow:0 0 16px 4px currentColor;animation:caSpark 2.8s ease-in-out infinite;opacity:0}
      @keyframes caCelebrationFade{to{opacity:1}} @keyframes caCelebrationOut{to{opacity:0;visibility:hidden}}
      @keyframes caRise{to{opacity:1;transform:translateY(0)}} @keyframes caPop{to{opacity:1;transform:translateY(0) scale(1)}}
      @keyframes caSpark{0%{transform:translateY(25vh) scale(.2);opacity:0}18%{opacity:1}100%{transform:translateY(-70vh) scale(1.4);opacity:0}}
      @media(prefers-reduced-motion:reduce){#cyberalfa-celebration *,#cyberalfa-celebration *:before{animation-duration:.01ms!important;animation-delay:0ms!important;transition:none!important}}
    `;
    document.head.appendChild(style);
  }
  function launch(config) {
    if (document.getElementById('cyberalfa-celebration')) return;
    addStyles();
    const duration = Math.max(5, Math.min(15, Number(config.duration) || DEFAULTS.duration));
    const root = document.createElement('div'); root.id = 'cyberalfa-celebration'; root.setAttribute('role','status'); root.setAttribute('aria-live','polite');
    const canvas = document.createElement('canvas'); root.appendChild(canvas);
    const copy = document.createElement('div'); copy.className = 'ca-copy';
    const eyebrow = document.createElement('div'); eyebrow.className = 'ca-eyebrow'; eyebrow.textContent = clean(config.eyebrow, DEFAULTS.eyebrow, 48);
    const year = document.createElement('div'); year.className = 'ca-year'; year.textContent = clean(config.year, DEFAULTS.year, 8);
    const title = document.createElement('div'); title.className = 'ca-title'; title.textContent = clean(config.title, DEFAULTS.title, 48);
    const taglines = document.createElement('div'); taglines.className = 'ca-taglines';
    [clean(config.taglineOne, DEFAULTS.taglineOne), clean(config.taglineTwo, DEFAULTS.taglineTwo)].forEach(line => { const row = document.createElement('div'); row.textContent = line; taglines.appendChild(row); });
    copy.append(eyebrow, year, title, taglines); root.appendChild(copy); document.body.appendChild(root);
    const ctx = canvas.getContext('2d'); let width = 0, height = 0, raf = 0, particles = [], rockets = [], lastBurst = 0;
    const resize = () => { const dpr = Math.min(window.devicePixelRatio || 1, 2); width = innerWidth; height = innerHeight; canvas.width = Math.floor(width*dpr); canvas.height = Math.floor(height*dpr); ctx.setTransform(dpr,0,0,dpr,0,0); };
    resize(); window.addEventListener('resize', resize, {passive:true});
    const colors = ['#73e6ff','#ffcf70','#ff80b7','#a5ff9d','#c6a4ff','#ffffff'];
    function burst(x,y){ for(let i=0;i<54;i++){const a=Math.PI*2*i/54+(Math.random()-.5)*.12, speed=1.1+Math.random()*4.2; particles.push({x,y,vx:Math.cos(a)*speed,vy:Math.sin(a)*speed,life:45+Math.random()*40,max:85,size:1+Math.random()*2.2,color:colors[Math.floor(Math.random()*colors.length)]});} }
    function frame(t){
      ctx.clearRect(0,0,width,height);
      if(config.fireworks !== false && t-lastBurst>760){
        const x=width*(.12+Math.random()*.76);
        rockets.push({x,y:height+8,vy:-(5+Math.random()*3),target:height*(.18+Math.random()*.34),color:colors[Math.floor(Math.random()*colors.length)]});
        lastBurst=t;
      }
      rockets=rockets.filter(r=>r.y>r.target);
      for(const r of rockets){r.y+=r.vy; r.vy*=.995; ctx.globalAlpha=.8; ctx.strokeStyle=r.color; ctx.lineWidth=2; ctx.shadowBlur=12; ctx.shadowColor=r.color; ctx.beginPath(); ctx.moveTo(r.x,r.y+18); ctx.lineTo(r.x,r.y); ctx.stroke(); if(r.y<=r.target+4){burst(r.x,r.y);r.y=r.target-1;}}
      particles=particles.filter(p=>p.life>0);
      for(const p of particles){p.x+=p.vx;p.y+=p.vy;p.vy+=.035;p.vx*=.992;p.life--;ctx.globalAlpha=Math.max(0,p.life/p.max);ctx.fillStyle=p.color;ctx.shadowBlur=12;ctx.shadowColor=p.color;ctx.beginPath();ctx.arc(p.x,p.y,p.size,0,Math.PI*2);ctx.fill();}
      ctx.globalAlpha=1;ctx.shadowBlur=0;raf=requestAnimationFrame(frame);
    }
    if(config.fireworks !== false && !matchMedia('(prefers-reduced-motion: reduce)').matches) raf=requestAnimationFrame(frame);
    window.setTimeout(()=>{root.classList.add('ca-leaving');window.setTimeout(()=>{cancelAnimationFrame(raf);window.removeEventListener('resize',resize);root.remove();},1000);},duration*1000);
  }
  async function load() {
    try {
      const [{initializeApp,getApps},{getFirestore,doc,getDoc}] = await Promise.all([
        import('https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js'),
        import('https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js')
      ]);
      const appName='cyberalfa-celebration-public';
      const app=getApps().find(item=>item.name===appName)||initializeApp(FIREBASE_CONFIG,appName);
      const snap=await getDoc(doc(getFirestore(app),'sites','cyberalfa','content','published'));
      const config={...DEFAULTS,...(snap.exists()?snap.data()?.content?.celebration||{}:{})};
      if(SITE_ID !== '__cms_preview__' && enabled(config)) launch(config);
    } catch(error) { console.info('CyberALFA celebration settings unavailable; site continues normally.',error); }
  }
  window.CyberALFACelebrationPreview = config => launch({...DEFAULTS,...(config || {})});
  window.addEventListener('message', event => {
    if(event.data?.type==='CYBERALFA_CELEBRATION_PREVIEW' && event.data.config) launch({...DEFAULTS,...event.data.config});
  });
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',load,{once:true}); else load();
})();

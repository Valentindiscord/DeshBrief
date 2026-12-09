/* Shared DeshBrief header behavior: date, live weather, search and latest headlines. */
(()=>{
  const currentPath=location.pathname.replace(/\/$/,'')||'/';
  document.querySelectorAll('.db-nav a').forEach(link=>{
    const href=new URL(link.href,location.origin).pathname.replace(/\/$/,'')||'/';
    const active=href===currentPath || (href!=='/' && currentPath.startsWith(href+'/'));
    if(active)link.classList.add('is-active');
    else if(currentPath.startsWith('/article/') && href==='/')link.classList.add('is-active');
  });
  const date=document.getElementById('db-header-date');
  if(date){date.textContent=new Intl.DateTimeFormat('en-IN',{timeZone:'Asia/Kolkata',weekday:'short',day:'numeric',month:'short',year:'numeric'}).format(new Date());}
  const weather=document.getElementById('db-header-weather');
  const weatherIcon=document.querySelector('.db-weather-icon');
  async function loadWeather(){
    if(!weather)return;
    try{
      const geo=await fetch('https://geocoding-api.open-meteo.com/v1/search?name=New%20Delhi&count=1&language=en&format=json');
      if(!geo.ok)throw new Error('geocoding unavailable');
      const place=(await geo.json()).results?.[0];if(!place)throw new Error('city unavailable');
      const r=await fetch(`https://api.open-meteo.com/v1/forecast?latitude=${place.latitude}&longitude=${place.longitude}&current=temperature_2m,weather_code&timezone=Asia%2FKolkata`);
      if(!r.ok)throw new Error('weather unavailable');
      const c=(await r.json()).current;const code=Number(c.weather_code);
      const desc=code===0?'Clear':code<=3?'Partly cloudy':[45,48].includes(code)?'Fog':code>=51&&code<=67?'Rain':code>=71&&code<=77?'Snow':code>=80&&code<=82?'Showers':code>=95?'Thunderstorm':'Cloudy';
      weather.textContent=`New Delhi ${Math.round(c.temperature_2m)}°C ${desc}`;
      if(weatherIcon)weatherIcon.textContent=code===0?'☀️':code<=3?'🌤️':code>=51&&code<=82?'🌧️':code>=95?'⛈️':'☁️';
    }catch(_){weather.textContent='New Delhi · Weather unavailable';}
  }
  loadWeather();
  const track=document.getElementById('db-header-latest');
  if(track){
    fetch('/api/articles',{headers:{Accept:'application/json'}}).then(r=>{if(!r.ok)throw new Error('latest unavailable');return r.json()}).then(d=>{
      const items=(d.articles||[]).slice(0,12);
      track.replaceChildren();
      if(!items.length){track.textContent='No recent headlines available.';track.style.animation='none';return;}
      const add=(list)=>list.forEach(a=>{const link=document.createElement('a');link.href='/article/'+encodeURIComponent(a.slug);link.textContent=a.title||'Read latest news';track.appendChild(link)});
      add(items);add(items);
    }).catch(()=>{track.textContent='Latest headlines are temporarily unavailable.';track.style.animation='none'});
  }
  const search=document.querySelector('.db-header-search');
  if(search)search.addEventListener('submit',e=>{const input=search.querySelector('input[name="q"]');if(!input?.value.trim()){e.preventDefault();input?.focus();}});
})();

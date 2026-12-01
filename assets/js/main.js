/* =====================================================
   rkevinrodas.github.io — main.js
   ===================================================== */
(() => {
  'use strict';

  /* ── Theme ──────────────────────────────────────── */
  const html = document.documentElement;
  const themeBtn = document.getElementById('theme-btn');
  const sys = window.matchMedia('(prefers-color-scheme: dark)');

  const setTheme = t => { html.setAttribute('data-theme', t); localStorage.setItem('kr-theme', t); };

  setTheme(localStorage.getItem('kr-theme') || (sys.matches ? 'dark' : 'light'));

  themeBtn?.addEventListener('click', () =>
    setTheme(html.getAttribute('data-theme') === 'dark' ? 'light' : 'dark')
  );
  sys.addEventListener('change', e => { if (!localStorage.getItem('kr-theme')) setTheme(e.matches ? 'dark' : 'light'); });

  /* ── Nav: scroll border ─────────────────────────── */
  const nav = document.querySelector('.nav');
  window.addEventListener('scroll', () => {
    if (nav) nav.style.borderBottomColor = scrollY > 10 ? 'var(--border-2)' : 'var(--border)';
  }, { passive: true });

  /* ── Nav: active link ───────────────────────────── */
  const path = location.pathname;
  document.querySelectorAll('.nav__links a, .nav__drawer a').forEach(a => {
    const href = a.getAttribute('href') || '';
    const isHome = (href.endsWith('index.html') || href === '/' || href === './')
                   && (path === '/' || path.endsWith('index.html') || path.endsWith('/'));
    const match  = !isHome && href.length > 1 && path.includes(href.replace('.html',''));
    if (isHome || match) a.classList.add('active');
  });

  /* ── Hamburger ──────────────────────────────────── */
  const burger = document.getElementById('nav-burger');
  const drawer = document.getElementById('nav-drawer');
  if (burger && drawer) {
    burger.addEventListener('click', () => {
      const open = drawer.classList.toggle('open');
      burger.setAttribute('aria-expanded', open);
      const [s1,s2,s3] = burger.querySelectorAll('span');
      if (open) { s1.style.transform='translateY(7px) rotate(45deg)'; s2.style.opacity='0'; s3.style.transform='translateY(-7px) rotate(-45deg)'; }
      else      { [s1,s2,s3].forEach(s=>{s.style.transform='';s.style.opacity='';}); }
    });
    drawer.querySelectorAll('a').forEach(a => a.addEventListener('click', () => {
      drawer.classList.remove('open');
      burger.setAttribute('aria-expanded','false');
      burger.querySelectorAll('span').forEach(s=>{s.style.transform='';s.style.opacity='';});
    }));
  }

  /* ── TOC active on scroll ───────────────────────── */
  const tocLinks = document.querySelectorAll('.toc__list a');
  if (tocLinks.length) {
    const headings = [...document.querySelectorAll('.post-body h2, .post-body h3')];
    const onScroll = () => {
      let cur = '';
      for (const h of headings) if (h.getBoundingClientRect().top <= 80) cur = '#' + h.id;
      tocLinks.forEach(l => l.classList.toggle('active', l.getAttribute('href') === cur));
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    onScroll();
  }

  /* ── Share buttons ──────────────────────────────── */
  const url   = encodeURIComponent(location.href);
  const title = encodeURIComponent(document.title);

  const tw = document.getElementById('share-twitter');
  const li = document.getElementById('share-linkedin');
  const cp = document.getElementById('share-copy');

  if (tw) { tw.href=`https://twitter.com/intent/tweet?url=${url}&text=${title}`; tw.target='_blank'; tw.rel='noopener noreferrer'; }
  if (li) { li.href=`https://www.linkedin.com/sharing/share-offsite/?url=${url}`; li.target='_blank'; li.rel='noopener noreferrer'; }
  if (cp) {
    cp.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(location.href);
        const i = cp.querySelector('i'), s = cp.querySelector('span');
        if (i) i.className='fas fa-check'; if (s) s.textContent='Copied!';
        setTimeout(() => { if (i) i.className='fas fa-link'; if (s) s.textContent='Copy Link'; }, 2000);
      } catch { alert('Link: ' + location.href); }
    });
  }

  /* ── Year ───────────────────────────────────────── */
  document.querySelectorAll('.js-year').forEach(el => el.textContent = new Date().getFullYear());
})();

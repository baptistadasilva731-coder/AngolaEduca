/**
 * AO_EDUCA Security & Data Core
 * Segurança de dados com encriptação local, gestão de sessões e auditoria
 */

const AO_EDUCA = {

    /* ── CRYPTO ── */
    crypto: {
      // Simple XOR + Base64 obfuscation for localStorage (client-side protection)
      key: 'AO_EDUCA_2024_ANGOLA_SECURE_KEY_v2',
  
      encrypt(data) {
        const str = JSON.stringify(data);
        const key = this.key;
        let result = '';
        for (let i = 0; i < str.length; i++) {
          result += String.fromCharCode(str.charCodeAt(i) ^ key.charCodeAt(i % key.length));
        }
        return btoa(unescape(encodeURIComponent(result)));
      },
  
      decrypt(encoded) {
        try {
          const str = decodeURIComponent(escape(atob(encoded)));
          const key = this.key;
          let result = '';
          for (let i = 0; i < str.length; i++) {
            result += String.fromCharCode(str.charCodeAt(i) ^ key.charCodeAt(i % key.length));
          }
          return JSON.parse(result);
        } catch { return null; }
      },
  
      // Simple hash for passwords (SHA-256 simulation with salting)
      async hashPassword(password) {
        const salt = 'AO_EDUCA_SALT_' + password.length;
        const data = new TextEncoder().encode(salt + password);
        const hash = await crypto.subtle.digest('SHA-256', data);
        return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2,'0')).join('');
      },
  
      generateToken() {
        const arr = new Uint8Array(32);
        crypto.getRandomValues(arr);
        return Array.from(arr).map(b => b.toString(16).padStart(2,'0')).join('');
      },
  
      generateId() {
        return Date.now().toString(36) + Math.random().toString(36).substr(2, 9);
      }
    },
  
    /* ── STORAGE ── */
    store: {
      get(key) {
        const raw = localStorage.getItem('AOE_' + key);
        if (!raw) return null;
        return AO_EDUCA.crypto.decrypt(raw);
      },
      set(key, data) {
        localStorage.setItem('AOE_' + key, AO_EDUCA.crypto.encrypt(data));
      },
      remove(key) {
        localStorage.removeItem('AOE_' + key);
      },
      clear() {
        Object.keys(localStorage).filter(k => k.startsWith('AOE_')).forEach(k => localStorage.removeItem(k));
      }
    },
  
    /* ── SESSION ── */
    session: {
      TIMEOUT: 30 * 60 * 1000, // 30 min
      timer: null,
  
      create(user) {
        const token = AO_EDUCA.crypto.generateToken();
        const sess = { userId: user.id, token, role: user.role, name: user.name, email: user.email, createdAt: Date.now(), expiresAt: Date.now() + AO_EDUCA.session.TIMEOUT };
        AO_EDUCA.store.set('session', sess);
        AO_EDUCA.audit.log('LOGIN', user.id, 'Sessão iniciada');
        this.startTimer();
        return sess;
      },
  
      get() {
        const sess = AO_EDUCA.store.get('session');
        if (!sess) return null;
        if (Date.now() > sess.expiresAt) { this.destroy(); return null; }
        return sess;
      },
  
      refresh() {
        const sess = this.get();
        if (sess) { sess.expiresAt = Date.now() + this.TIMEOUT; AO_EDUCA.store.set('session', sess); }
      },
  
      destroy() {
        const sess = AO_EDUCA.store.get('session');
        if (sess) AO_EDUCA.audit.log('LOGOUT', sess.userId, 'Sessão encerrada');
        AO_EDUCA.store.remove('session');
        clearInterval(this.timer);
      },
  
      startTimer() {
        clearInterval(this.timer);
        this.timer = setInterval(() => {
          const s = AO_EDUCA.store.get('session');
          if (s && Date.now() > s.expiresAt) {
            this.destroy();
            AO_EDUCA.ui.showToast('Sessão expirada. Por favor faça login novamente.', 'error');
            AO_EDUCA.app.showPage('home');
            AO_EDUCA.app.updateNavbar();
          }
        }, 60000);
      }
    },
  
    /* ── USERS ── */
    users: {
      getAll() { return AO_EDUCA.store.get('users') || []; },
      save(users) { AO_EDUCA.store.set('users', users); },
  
      async register(data) {
        // Input validation
        if (!AO_EDUCA.validation.name(data.name)) throw new Error('Nome inválido. Mínimo 3 caracteres.');
        if (!AO_EDUCA.validation.email(data.email)) throw new Error('Email inválido.');
        if (!AO_EDUCA.validation.password(data.password)) throw new Error('Senha deve ter mínimo 8 caracteres, uma maiúscula e um número.');
        if (!AO_EDUCA.validation.angolaBi(data.bi)) throw new Error('Número de BI angolano inválido (9 dígitos + 2 letras).');
  
        const users = this.getAll();
        if (users.find(u => u.email.toLowerCase() === data.email.toLowerCase())) throw new Error('Email já registado.');
        if (users.find(u => u.bi === data.bi)) throw new Error('BI já registado.');
  
        const hash = await AO_EDUCA.crypto.hashPassword(data.password);
        const user = {
          id: AO_EDUCA.crypto.generateId(),
          name: AO_EDUCA.validation.sanitize(data.name),
          email: data.email.toLowerCase().trim(),
          bi: data.bi.toUpperCase().trim(),
          phone: AO_EDUCA.validation.sanitize(data.phone || ''),
          province: data.province || '',
          passwordHash: hash,
          role: 'student',
          active: true,
          createdAt: Date.now(),
          enrolledCourses: [],
          completedCourses: [],
          certificates: [],
          loginAttempts: 0,
          lockedUntil: null
        };
        users.push(user);
        this.save(users);
        AO_EDUCA.audit.log('REGISTER', user.id, `Novo utilizador: ${user.email}`);
        return user;
      },
  
      async login(email, password) {
        const users = this.getAll();
        const user = users.find(u => u.email.toLowerCase() === email.toLowerCase().trim());
  
        if (!user) throw new Error('Email ou senha incorretos.');
        if (!user.active) throw new Error('Conta desactivada. Contacte o suporte.');
  
        // Brute-force protection
        if (user.lockedUntil && Date.now() < user.lockedUntil) {
          const mins = Math.ceil((user.lockedUntil - Date.now()) / 60000);
          throw new Error(`Conta bloqueada. Tente em ${mins} minuto(s).`);
        }
  
        const hash = await AO_EDUCA.crypto.hashPassword(password);
        if (user.passwordHash !== hash) {
          user.loginAttempts = (user.loginAttempts || 0) + 1;
          if (user.loginAttempts >= 5) {
            user.lockedUntil = Date.now() + 15 * 60 * 1000; // 15 min lock
            user.loginAttempts = 0;
            AO_EDUCA.audit.log('SECURITY', user.id, `Conta bloqueada após tentativas excessivas`);
          }
          this.save(users);
          throw new Error(`Email ou senha incorretos. ${5 - (user.loginAttempts || 0)} tentativa(s) restantes.`);
        }
  
        user.loginAttempts = 0;
        user.lockedUntil = null;
        user.lastLogin = Date.now();
        this.save(users);
        return user;
      },
  
      getById(id) { return this.getAll().find(u => u.id === id) || null; },
  
      update(id, updates) {
        const users = this.getAll();
        const idx = users.findIndex(u => u.id === id);
        if (idx < 0) return;
        users[idx] = { ...users[idx], ...updates };
        this.save(users);
        return users[idx];
      }
    },
  
    /* ── COURSES ── */
    courses: {
      getAll() { return AO_EDUCA.store.get('courses') || AO_EDUCA.data.defaultCourses(); },
      save(courses) { AO_EDUCA.store.set('courses', courses); },
      getById(id) { return this.getAll().find(c => c.id === id) || null; },
  
      enroll(userId, courseId) {
        const users = AO_EDUCA.users.getAll();
        const idx = users.findIndex(u => u.id === userId);
        if (idx < 0) return;
        if (!users[idx].enrolledCourses.includes(courseId)) {
          users[idx].enrolledCourses.push(courseId);
          users[idx].progress = users[idx].progress || {};
          users[idx].progress[courseId] = { lessonIndex: 0, quizAnswers: {}, startedAt: Date.now() };
          AO_EDUCA.users.save(users);
          AO_EDUCA.audit.log('ENROLL', userId, `Inscrito no curso ${courseId}`);
  
          // Update course student count
          const courses = AO_EDUCA.courses.getAll();
          const ci = courses.findIndex(c => c.id === courseId);
          if (ci >= 0) { courses[ci].students = (courses[ci].students || 0) + 1; AO_EDUCA.courses.save(courses); }
        }
      },
  
      updateProgress(userId, courseId, lessonIndex) {
        const users = AO_EDUCA.users.getAll();
        const idx = users.findIndex(u => u.id === userId);
        if (idx < 0) return;
        users[idx].progress = users[idx].progress || {};
        users[idx].progress[courseId] = users[idx].progress[courseId] || {};
        users[idx].progress[courseId].lessonIndex = lessonIndex;
        AO_EDUCA.users.save(users);
      },
  
      complete(userId, courseId) {
        const users = AO_EDUCA.users.getAll();
        const idx = users.findIndex(u => u.id === userId);
        if (idx < 0) return;
        if (!users[idx].completedCourses.includes(courseId)) {
          users[idx].completedCourses.push(courseId);
          const certId = AO_EDUCA.crypto.generateId();
          users[idx].certificates = users[idx].certificates || [];
          users[idx].certificates.push({ id: certId, courseId, issuedAt: Date.now(), hash: AO_EDUCA.crypto.generateToken().substr(0,16).toUpperCase() });
          AO_EDUCA.users.save(users);
          AO_EDUCA.audit.log('COMPLETE', userId, `Curso ${courseId} concluído. Certificado ${certId}`);
        }
      }
    },
  
    /* ── AUDIT LOG ── */
    audit: {
      log(action, userId, detail) {
        const logs = AO_EDUCA.store.get('audit_log') || [];
        logs.unshift({ id: AO_EDUCA.crypto.generateId(), action, userId, detail, timestamp: Date.now(), ip: 'client' });
        if (logs.length > 500) logs.splice(500);
        AO_EDUCA.store.set('audit_log', logs);
      },
      getAll() { return AO_EDUCA.store.get('audit_log') || []; }
    },
  
    /* ── VALIDATION ── */
    validation: {
      email: e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e.trim()),
      password: p => p.length >= 8 && /[A-Z]/.test(p) && /[0-9]/.test(p),
      name: n => n.trim().length >= 3 && n.trim().length <= 80,
      angolaBi: bi => /^\d{9}[A-Z]{2}$/.test(bi.trim().toUpperCase()),
      sanitize: s => s.replace(/[<>"'`]/g, '').trim().substr(0, 255)
    },
  
    /* ── DEFAULT DATA ── */
    data: {
      defaultCourses() {
        return [
          { id:'c001', title:'Programação com Python', category:'tech', level:'Iniciante', duration:'24h', lessons:[ {title:'Introdução ao Python',duration:'12min',content:'Python é uma das linguagens mais usadas no mundo. Nesta aula vamos instalar e configurar o ambiente de desenvolvimento. Vamos aprender sobre variáveis, tipos de dados e as estruturas básicas da linguagem.'}, {title:'Variáveis e Tipos de Dados',duration:'18min',content:'Aprenda a declarar variáveis em Python: inteiros, floats, strings e booleanos. Exploraremos conversão de tipos e as melhores práticas para nomear variáveis seguindo a convenção PEP8.'}, {title:'Estruturas de Controlo',duration:'22min',content:'Condicionais if/elif/else, loops for e while. Exemplos práticos do dia a dia usando dados de Angola, como calcular impostos e processar listas de produtos.'}, {title:'Funções e Módulos',duration:'20min',content:'Como criar funções reutilizáveis, passar parâmetros e retornar valores. Importação de módulos padrão do Python como math, datetime e os.'}, {title:'Projecto Final: Calculadora',duration:'30min',content:'Vamos construir uma calculadora completa com interface de linha de comando. O projecto inclui todas as operações básicas e tratamento de erros.'} ], quiz:[{q:'Qual o símbolo para comentário em Python?',opts:['// comentário','# comentário','/* comentário */','-- comentário'],correct:1},{q:'Como imprimir texto em Python?',opts:['echo "texto"','console.log("texto")','print("texto")','printf("texto")'],correct:2},{q:'Qual é o tipo de dados para números decimais?',opts:['int','string','boolean','float'],correct:3}], description:'Aprende a programar desde zero com Python, a linguagem mais popular do mundo.', instructor:'Prof. José Mário', instructorBio:'Engenheiro de Software com 10 anos de experiência.', image:'🐍', color:'#1565C0', bgColor:'#E8F4FD', students:245, rating:4.8, tags:['Python','Programação','Iniciante'] },
          { id:'c002', title:'Marketing Digital em Angola', category:'business', level:'Intermédio', duration:'18h', lessons:[ {title:'O Mercado Digital Angolano',duration:'15min',content:'Análise do ecossistema digital em Angola: penetração da internet, redes sociais mais usadas (Facebook, Instagram, TikTok, WhatsApp), e as oportunidades para negócios locais.'}, {title:'Criação de Conteúdo para Redes Sociais',duration:'25min',content:'Como criar conteúdo relevante para o público angolano. Estratégias de copywriting em português europeu vs português angolano. Ferramentas gratuitas para criar imagens e vídeos.'}, {title:'Google Ads e Facebook Ads',duration:'30min',content:'Criação de campanhas pagas com orçamento reduzido. Segmentação por províncias angolanas, interesses e comportamentos. Análise de métricas essenciais: CPC, CTR e ROAS.'}, {title:'E-commerce em Angola',duration:'22min',content:'Como montar uma loja online em Angola. Integração com Multicaixa Express e pagamentos móveis. Logística e entrega nas 18 províncias.'} ], quiz:[{q:'Qual rede social tem maior penetração em Angola?',opts:['Twitter','LinkedIn','Facebook','Pinterest'],correct:2},{q:'O que significa CPC em marketing digital?',opts:['Custo Por Clique','Campanha Por Conteúdo','Conta de Publicidade','Clientes Por Campanha'],correct:0},{q:'Qual plataforma de pagamento é mais usada em Angola?',opts:['PayPal','Multicaixa Express','Stripe','PicPay'],correct:1}], description:'Domine o marketing digital adaptado à realidade angolana e expanda o seu negócio.', instructor:'Dra. Ana Ferreira', instructorBio:'Consultora de Marketing Digital com clientes em Angola e Portugal.', image:'📱', color:'#E65100', bgColor:'#FFF3E0', students:189, rating:4.7, tags:['Marketing','Negócios','Angola'] },
          { id:'c003', title:'Inglês para Negócios', category:'lingua', level:'Iniciante', duration:'30h', lessons:[ {title:'Business Vocabulary Essentials',duration:'20min',content:'Vocabulário fundamental para reuniões, emails e apresentações profissionais. 200 palavras e frases essenciais para o ambiente corporativo. Pronúncia e contexto de uso.'}, {title:'Writing Professional Emails',duration:'25min',content:'Estrutura de emails formais em inglês: saudações, corpo da mensagem, despedidas. Modelos práticos para diferentes situações: pedidos, reclamações, propostas e follow-ups.'}, {title:'Presentations and Meetings',duration:'30min',content:'Como conduzir uma reunião em inglês. Frases para concordar, discordar educadamente, pedir esclarecimentos e resumir pontos. Estrutura de uma apresentação profissional.'}, {title:'Negotiation in English',duration:'28min',content:'Técnicas de negociação em inglês: fazer ofertas, contrapropostas, chegar a acordos. Linguagem formal e informal em contextos de negócio internacionais.'} ], quiz:[{q:'Como responder a um email formal em inglês?',opts:['Hey! Sure thing...','Dear [Name], Thank you for...','Yo, got it...','Alright...'],correct:1},{q:'O que significa "follow-up" em contexto profissional?',opts:['Dar follow no Instagram','Acompanhamento / contacto posterior','Subir de posição','Fazer uma pausa'],correct:1},{q:'Como pedir esclarecimento numa reunião em inglês?',opts:['What are you saying?!','Could you please clarify that?','Huh?','I dont get it'],correct:1}], description:'Aprenda inglês focado no ambiente profissional e abra portas para o mercado global.', instructor:'Sarah Johnson', instructorBio:'Professora nativa com 12 anos a ensinar inglês de negócios.', image:'🇬🇧', color:'#6A1B9A', bgColor:'#F3E5F5', students:312, rating:4.9, tags:['Inglês','Idiomas','Negócios'] },
          { id:'c004', title:'Saúde Pública e Primeiros Socorros', category:'saude', level:'Iniciante', duration:'12h', lessons:[ {title:'Fundamentos de Primeiros Socorros',duration:'20min',content:'Princípios básicos de primeiros socorros segundo a Cruz Vermelha. O que fazer nas primeiras horas após um acidente: avaliação do local, proteção, alerta e socorro básico.'}, {title:'Doenças Prevalentes em Angola',duration:'25min',content:'Malária, cólera, tuberculose e febres hemorrágicas: prevenção, sintomas e quando procurar ajuda médica. Vacinação e profilaxia disponível em Angola.'}, {title:'Nutrição e Saúde Comunitária',duration:'22min',content:'Alimentação saudável com recursos locais angolanos. Combate à desnutrição infantil. Higiene alimentar e qualidade da água. Programas de saúde pública em Angola.'} ], quiz:[{q:'Qual o número de emergência médica em Angola?',opts:['112','115','199','192'],correct:1},{q:'Qual doença é principal causa de mortalidade infantil em Angola?',opts:['Gripe','Malária','Diabetes','Hipertensão'],correct:1},{q:'O que fazer primeiro ao encontrar um acidente?',opts:['Filmar e partilhar','Garantir segurança do local e ligar 115','Mover os feridos imediatamente','Esperar que outros ajudem'],correct:1}], description:'Conhecimentos essenciais de saúde adaptados à realidade angolana para salvar vidas.', instructor:'Dr. Carlos Ndombe', instructorBio:'Médico com 15 anos de trabalho em saúde pública em Angola.', image:'🏥', color:'#1B5E20', bgColor:'#E8F5E9', students:421, rating:4.6, tags:['Saúde','Primeiros Socorros','Comunidade'] },
          { id:'c005', title:'Design Gráfico com Canva', category:'arte', level:'Iniciante', duration:'15h', lessons:[ {title:'Interface e Ferramentas do Canva',duration:'15min',content:'Tour completo pelo Canva gratuito: tipos de documentos, paletas de cores, tipografia e elementos. Como organizar projetos e usar templates profissionais adaptados ao mercado africano.'}, {title:'Criação de Identidade Visual',duration:'25min',content:'Princípios de branding: escolha de cores, fontes e ícones. Criação de logótipos simples, cartões de visita e papel timbrado para pequenas empresas angolanas.'}, {title:'Material para Redes Sociais',duration:'20min',content:'Dimensões correctas para Facebook, Instagram, TikTok e WhatsApp. Criação de posts, stories e banners promocionais. Coerência visual entre diferentes plataformas.'}, {title:'Apresentações Profissionais',duration:'22min',content:'Como criar apresentações impactantes no Canva. Slides para reuniões de negócios, propostas comerciais e apresentações académicas com design profissional.'} ], quiz:[{q:'Qual a dimensão recomendada para posts no Instagram?',opts:['1920x1080','1080x1080','800x600','720x480'],correct:1},{q:'O que é identidade visual?',opts:['Apenas o logótipo','Conjunto de elementos visuais que representam uma marca','A foto de perfil nas redes sociais','O slogan da empresa'],correct:1},{q:'Para que serve um mood board?',opts:['Guardar passwords','Reunir referências visuais para um projecto','Gerir equipas','Editar vídeos'],correct:1}], description:'Crie designs profissionais de graça com o Canva e destaque-se nas redes sociais.', instructor:'Marta Pinto', instructorBio:'Designer gráfica com portfólio de mais de 200 clientes em África.', image:'🎨', color:'#880E4F', bgColor:'#FCE4EC', students:278, rating:4.8, tags:['Design','Criatividade','Redes Sociais'] },
          { id:'c006', title:'Electricidade Básica e Instalações', category:'engenharia', level:'Iniciante', duration:'20h', lessons:[ {title:'Segurança Eléctrica Fundamental',duration:'20min',content:'Princípios de segurança antes de trabalhar com electricidade: EPIs, como desligar o quadro eléctrico, testes com multímetro. Normas eléctricas vigentes em Angola.'}, {title:'Circuitos Eléctricos Residenciais',duration:'30min',content:'Como funciona a instalação eléctrica de uma casa: entrada de força, quadro de distribuição, circuitos de iluminação e tomadas. Leitura de diagramas eléctricos básicos.'}, {title:'Instalação de Tomadas e Interruptores',duration:'25min',content:'Procedimento passo a passo para instalar tomadas, interruptores e disjuntores. Materiais necessários, ferramentas e normas de qualidade para instalações seguras.'} ], quiz:[{q:'O que fazer antes de qualquer trabalho eléctrico?',opts:['Ligar mais aparelhos','Desligar o quadro eléctrico principal','Usar luvas de borracha apenas','Trabalhar com a corrente ligada com cuidado'],correct:1},{q:'Qual a voltagem da rede eléctrica doméstica em Angola?',opts:['110V','220V','380V','12V'],correct:1},{q:'Para que serve um disjuntor?',opts:['Aumentar a voltagem','Proteger o circuito de sobrecarga','Reduzir o consumo','Guardar energia'],correct:1}], description:'Aprenda electricidade básica com segurança e práticas adaptadas ao contexto angolano.', instructor:'Eng. António Silva', instructorBio:'Engenheiro Electrotécnico com 18 anos de experiência em Angola.', image:'⚡', color:'#0D47A1', bgColor:'#E3F2FD', students:156, rating:4.5, tags:['Engenharia','Electricidade','Prático'] }
        ];
      }
    },
  
    /* ── UI HELPERS ── */
    ui: {
      toasts: [],
      showToast(msg, type='success') {
        const container = document.getElementById('toastContainer');
        if (!container) return;
        const el = document.createElement('div');
        el.className = `toast-custom ${type}`;
        const icons = { success:'✅', error:'❌', info:'ℹ️', warning:'⚠️' };
        el.innerHTML = `<span>${icons[type]||'ℹ️'}</span><span>${msg}</span>`;
        container.appendChild(el);
        setTimeout(() => { el.style.opacity='0'; el.style.transform='translateX(30px)'; el.style.transition='all .3s'; setTimeout(()=>el.remove(),300); }, 4000);
      },
  
      showSpinner(show) {
        let el = document.getElementById('loadingSpinner');
        if (!el) return;
        el.style.display = show ? 'flex' : 'none';
      },
  
      formatDate(ts) {
        return new Date(ts).toLocaleDateString('pt-AO', { day:'2-digit', month:'2-digit', year:'numeric' });
      },
  
      timeAgo(ts) {
        const diff = Date.now() - ts;
        const mins = Math.floor(diff/60000);
        if (mins < 1) return 'agora mesmo';
        if (mins < 60) return `há ${mins}min`;
        const hrs = Math.floor(mins/60);
        if (hrs < 24) return `há ${hrs}h`;
        return `há ${Math.floor(hrs/24)} dias`;
      }
    },
  
    /* ── APP STATE ── */
    app: {
      currentPage: 'home',
      currentCourseId: null,
      currentLessonIndex: 0,
  
      init() {
        // Seed admin if not exists
        AO_EDUCA.app.seedAdmin();
        AO_EDUCA.app.seedCourses();
        AO_EDUCA.app.updateNavbar();
        AO_EDUCA.app.showPage('home');
  
        // Activity listener for session refresh
        ['click','keypress','mousemove'].forEach(e => {
          document.addEventListener(e, () => AO_EDUCA.session.refresh(), { passive: true });
        });
  
        // Resume session
        const sess = AO_EDUCA.session.get();
        if (sess) {
          AO_EDUCA.session.startTimer();
          AO_EDUCA.app.updateNavbar();
        }
      },
  
      async seedAdmin() {
        const users = AO_EDUCA.users.getAll();
        if (!users.find(u => u.role === 'admin')) {
          const hash = await AO_EDUCA.crypto.hashPassword('Admin@2024');
          const admin = {
            id: 'admin_001', name: 'Administrador AO_Educa', email: 'admin@aoeduca.ao',
            bi: '000000000AA', phone: '+244 923 000 000', province: 'Luanda',
            passwordHash: hash, role: 'admin', active: true, createdAt: Date.now(),
            enrolledCourses: [], completedCourses: [], certificates: [], loginAttempts: 0
          };
          users.push(admin);
          AO_EDUCA.users.save(users);
        }
      },
  
      seedCourses() {
        if (!AO_EDUCA.store.get('courses')) {
          AO_EDUCA.courses.save(AO_EDUCA.data.defaultCourses());
        }
      },
  
      showPage(page, data) {
        document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
        const el = document.getElementById('page-' + page);
        if (el) { el.classList.add('active'); this.currentPage = page; }
        window.scrollTo(0,0);
        if (page === 'courses') AO_EDUCA.render.coursesCatalog();
        if (page === 'dashboard') AO_EDUCA.render.dashboard();
        if (page === 'admin') AO_EDUCA.render.adminPanel();
        if (page === 'course-view' && data) AO_EDUCA.render.courseView(data);
        if (page === 'certificates') AO_EDUCA.render.certificates();
      },
  
      updateNavbar() {
        const sess = AO_EDUCA.session.get();
        const guestNav = document.getElementById('guestNav');
        const userNav = document.getElementById('userNav');
        const adminNav = document.getElementById('adminNav');
        const userNameEl = document.getElementById('navUserName');
        if (!guestNav) return;
        if (sess) {
          guestNav.classList.add('d-none');
          userNav.classList.remove('d-none');
          if (userNameEl) userNameEl.textContent = sess.name.split(' ')[0];
          if (adminNav) adminNav.classList.toggle('d-none', sess.role !== 'admin');
        } else {
          guestNav.classList.remove('d-none');
          userNav.classList.add('d-none');
          if (adminNav) adminNav.classList.add('d-none');
        }
      },
  
      logout() {
        AO_EDUCA.session.destroy();
        AO_EDUCA.app.updateNavbar();
        AO_EDUCA.app.showPage('home');
        AO_EDUCA.ui.showToast('Sessão encerrada com sucesso.', 'info');
      }
    },
  
    /* ── RENDER ── */
    render: {
      coursesCatalog(filter='') {
        const sess = AO_EDUCA.session.get();
        const courses = AO_EDUCA.courses.getAll();
        const user = sess ? AO_EDUCA.users.getById(sess.userId) : null;
        const container = document.getElementById('courseGrid');
        if (!container) return;
        const filtered = filter ? courses.filter(c => c.category === filter || c.tags?.some(t => t.toLowerCase().includes(filter.toLowerCase()))) : courses;
  
        container.innerHTML = filtered.map(course => {
          const enrolled = user && user.enrolledCourses?.includes(course.id);
          const completed = user && user.completedCourses?.includes(course.id);
          const progress = user && user.progress && user.progress[course.id] ? Math.round((user.progress[course.id].lessonIndex / course.lessons.length) * 100) : 0;
          const catMap = { tech:'badge-tech', business:'badge-business', lingua:'badge-lingua', saude:'badge-saude', arte:'badge-arte', engenharia:'badge-engenharia' };
          const btn = completed
            ? `<button class="btn-card-certificate" onclick="AO_EDUCA.render.showCertificate('${course.id}')">🏆 Ver Certificado</button>`
            : enrolled
            ? `<button class="btn-card-continue" onclick="AO_EDUCA.app.showPage('course-view','${course.id}')">▶ Continuar</button>`
            : `<button class="btn-card-enroll" onclick="AO_EDUCA.actions.enrollCourse('${course.id}')">Inscrever-se Grátis</button>`;
          return `<div class="col-md-6 col-lg-4 mb-4">
            <div class="card h-100" style="cursor:pointer" onclick="AO_EDUCA.actions.openCourse('${course.id}')">
              <div class="card-body p-4">
                <span style="font-size:48px;display:block;margin-bottom:12px">${course.image}</span>
                <span class="card-category-badge ${catMap[course.category]||'badge-tech'}">${course.category.charAt(0).toUpperCase()+course.category.slice(1)}</span>
                <h5 class="card-title">${course.title}</h5>
                <p class="card-text">${course.description}</p>
                ${enrolled && !completed ? `<div class="progress-thin mt-3 mb-1"><div class="progress-bar" style="width:${progress}%"></div></div><small class="text-muted">${progress}% concluído</small>` : ''}
              </div>
              <div class="card-footer bg-transparent px-4 pb-4">
                <div class="card-footer-meta">
                  <div><small class="text-muted">⏱ ${course.duration} &nbsp;|&nbsp; 👤 ${course.students} alunos</small></div>
                  <span style="font-size:13px;color:#F5A623;font-weight:700">★ ${course.rating}</span>
                </div>
                <div class="mt-3" onclick="e=>e.stopPropagation()">${btn}</div>
              </div>
            </div>
          </div>`;
        }).join('');
      },
  
      dashboard() {
        const sess = AO_EDUCA.session.get();
        if (!sess) { AO_EDUCA.app.showPage('home'); return; }
        const user = AO_EDUCA.users.getById(sess.userId);
        if (!user) return;
        const el = document.getElementById('dashboardContent');
        if (!el) return;
        const courses = AO_EDUCA.courses.getAll();
        const enrolledCourses = user.enrolledCourses?.map(id => courses.find(c=>c.id===id)).filter(Boolean) || [];
        const completedCount = user.completedCourses?.length || 0;
        const certCount = user.certificates?.length || 0;
  
        el.innerHTML = `
          <div class="row mb-4">
            <div class="col-12 mb-4"><h2 style="font-family:var(--font-display);font-weight:800">Olá, ${user.name.split(' ')[0]}! 👋</h2><p class="text-muted">Bem-vindo de volta à sua área de aprendizagem.</p></div>
            <div class="col-6 col-md-3 mb-3"><div class="stat-card"><div class="stat-num text-red">${user.enrolledCourses?.length||0}</div><div class="stat-label">Cursos Inscritos</div></div></div>
            <div class="col-6 col-md-3 mb-3"><div class="stat-card"><div class="stat-num" style="color:var(--success)">${completedCount}</div><div class="stat-label">Cursos Completos</div></div></div>
            <div class="col-6 col-md-3 mb-3"><div class="stat-card"><div class="stat-num text-gold">${certCount}</div><div class="stat-label">Certificados</div></div></div>
            <div class="col-6 col-md-3 mb-3"><div class="stat-card"><div class="stat-num">${user.province||'—'}</div><div class="stat-label">Província</div></div></div>
          </div>
          <h4 style="font-family:var(--font-display);font-weight:700;margin-bottom:20px">Os Meus Cursos</h4>
          ${enrolledCourses.length ? `<div class="row">${enrolledCourses.map(c=>{
            const prog = user.progress && user.progress[c.id] ? Math.round((user.progress[c.id].lessonIndex/c.lessons.length)*100):0;
            const done = user.completedCourses?.includes(c.id);
            return `<div class="col-md-6 mb-3"><div class="card p-3 d-flex flex-row align-items-center gap-3">
              <span style="font-size:36px">${c.image}</span>
              <div style="flex:1"><div style="font-family:var(--font-display);font-weight:700;font-size:15px">${c.title}</div>
              <div class="progress-thin my-2"><div class="progress-bar" style="width:${done?100:prog}%"></div></div>
              <small class="text-muted">${done?'✅ Concluído':prog+'% completo'}</small></div>
              <button class="${done?'btn-card-certificate':'btn-card-continue'}" onclick="AO_EDUCA.app.showPage('course-view','${c.id}')">${done?'🏆':'▶'}</button>
            </div></div>`;
          }).join('')}</div>` : `<div class="text-center py-5"><p class="text-muted">Ainda não está inscrito em nenhum curso.</p><button class="btn-card-enroll" onclick="AO_EDUCA.app.showPage('courses')">Explorar Cursos</button></div>`}`;
      },
  
      courseView(courseId) {
        const sess = AO_EDUCA.session.get();
        if (!sess) { AO_EDUCA.ui.showToast('Precisa de fazer login para aceder ao curso.','error'); AO_EDUCA.app.showPage('home'); return; }
        AO_EDUCA.app.currentCourseId = courseId;
        const course = AO_EDUCA.courses.getById(courseId);
        if (!course) return;
        const user = AO_EDUCA.users.getById(sess.userId);
        const progress = user?.progress?.[courseId];
        AO_EDUCA.app.currentLessonIndex = progress?.lessonIndex || 0;
  
        const container = document.getElementById('courseViewContent');
        if (!container) return;
  
        container.innerHTML = `
          <div class="row g-4">
            <div class="col-lg-8">
              <div class="video-placeholder mb-4" id="lessonContent">
                <div style="text-align:center;padding:40px">
                  <button class="play-btn mb-4" onclick="AO_EDUCA.render.startLesson()">▶</button>
                  <h3 style="font-family:var(--font-display);font-weight:700">${course.title}</h3>
                  <p style="color:rgba(255,255,255,0.6);margin-top:8px">${course.instructor}</p>
                </div>
              </div>
              <div class="card p-4" id="lessonBody"></div>
            </div>
            <div class="col-lg-4">
              <div class="lesson-sidebar" id="lessonSidebar">
                <div style="padding:16px 18px;border-bottom:1px solid rgba(255,255,255,0.1)">
                  <div style="font-family:var(--font-display);font-weight:700;color:white;font-size:15px">${course.title}</div>
                  <div style="font-size:12px;color:rgba(255,255,255,0.4);margin-top:4px">${course.lessons.length} aulas • ${course.duration}</div>
                </div>
                ${course.lessons.map((l,i)=>{
                  const done = user?.progress?.[courseId]?.lessonIndex > i || user?.completedCourses?.includes(courseId);
                  return `<div class="lesson-item ${i===AO_EDUCA.app.currentLessonIndex?'active':''} ${done?'completed':''}" id="lesson-item-${i}" onclick="AO_EDUCA.render.showLesson(${i})">
                    <div class="lesson-dot"></div>
                    <div><div class="lesson-title">${l.title}</div></div>
                    <span class="lesson-duration">${l.duration}</span>
                  </div>`;
                }).join('')}
                <div style="padding:16px 18px;border-top:1px solid rgba(255,255,255,0.1)">
                  <button class="btn-card-continue w-100" onclick="AO_EDUCA.render.showQuiz()">📝 Fazer Quiz Final</button>
                </div>
              </div>
            </div>
          </div>`;
        AO_EDUCA.render.showLesson(AO_EDUCA.app.currentLessonIndex);
      },
  
      showLesson(idx) {
        const course = AO_EDUCA.courses.getById(AO_EDUCA.app.currentCourseId);
        if (!course || !course.lessons[idx]) return;
        const sess = AO_EDUCA.session.get();
        AO_EDUCA.app.currentLessonIndex = idx;
        AO_EDUCA.courses.updateProgress(sess.userId, AO_EDUCA.app.currentCourseId, idx);
  
        document.querySelectorAll('.lesson-item').forEach((el,i) => {
          el.classList.toggle('active', i===idx);
        });
  
        const lesson = course.lessons[idx];
        const body = document.getElementById('lessonBody');
        if (body) {
          body.innerHTML = `
            <h4 style="font-family:var(--font-display);font-weight:700;margin-bottom:12px">${lesson.title}</h4>
            <div style="color:var(--gray-600);line-height:1.8;margin-bottom:24px">${lesson.content}</div>
            <div style="display:flex;gap:12px;flex-wrap:wrap">
              ${idx > 0 ? `<button class="btn-card-enroll" onclick="AO_EDUCA.render.showLesson(${idx-1})">← Anterior</button>` : ''}
              ${idx < course.lessons.length-1 ? `<button class="btn-card-continue" onclick="AO_EDUCA.render.showLesson(${idx+1})">Próxima →</button>` : `<button class="btn-card-continue" onclick="AO_EDUCA.render.showQuiz()">📝 Quiz Final →</button>`}
            </div>`;
        }
      },
  
      startLesson() { AO_EDUCA.render.showLesson(AO_EDUCA.app.currentLessonIndex); },
  
      showQuiz() {
        const course = AO_EDUCA.courses.getById(AO_EDUCA.app.currentCourseId);
        if (!course) return;
        const container = document.getElementById('courseViewContent');
        let answers = {};
  
        const renderQ = (qi) => {
          const q = course.quiz[qi];
          return `<div class="mb-4" id="quiz-q-${qi}">
            <h5 style="font-family:var(--font-display);font-weight:700;margin-bottom:16px">${qi+1}. ${q.q}</h5>
            ${q.opts.map((o,oi)=>`<div class="quiz-option mb-2" id="qopt-${qi}-${oi}" onclick="AO_EDUCA.render.selectQuizOpt(${qi},${oi},${q.correct})">
              <span class="quiz-opt-letter">${'ABCD'[oi]}</span><span>${o}</span>
            </div>`).join('')}
          </div>`;
        };
  
        container.innerHTML = `
          <div class="card p-4 p-md-5" style="max-width:700px;margin:0 auto">
            <div class="section-eyebrow">Quiz Final</div>
            <h2 style="font-family:var(--font-display);font-weight:800;margin-bottom:8px">${course.title}</h2>
            <p class="text-muted mb-4">Responda a todas as questões para obter o seu certificado.</p>
            <div id="quizBody">${course.quiz.map((_,i)=>renderQ(i)).join('')}</div>
            <button class="btn-primary-main mt-3" onclick="AO_EDUCA.render.submitQuiz()" id="quizSubmitBtn">Submeter Quiz</button>
          </div>`;
        AO_EDUCA._quizAnswers = {};
      },
  
      selectQuizOpt(qi, oi, correct) {
        AO_EDUCA._quizAnswers = AO_EDUCA._quizAnswers || {};
        AO_EDUCA._quizAnswers[qi] = oi;
        document.querySelectorAll(`[id^="qopt-${qi}-"]`).forEach(el => el.classList.remove('selected'));
        document.getElementById(`qopt-${qi}-${oi}`)?.classList.add('selected');
      },
  
      submitQuiz() {
        const course = AO_EDUCA.courses.getById(AO_EDUCA.app.currentCourseId);
        const answers = AO_EDUCA._quizAnswers || {};
        if (Object.keys(answers).length < course.quiz.length) {
          AO_EDUCA.ui.showToast('Por favor responda todas as questões.','warning'); return;
        }
        let score = 0;
        course.quiz.forEach((q,qi) => {
          const isCorrect = answers[qi] === q.correct;
          if (isCorrect) score++;
          const sel = document.getElementById(`qopt-${qi}-${answers[qi]}`);
          const cor = document.getElementById(`qopt-${qi}-${q.correct}`);
          if (sel && !isCorrect) sel.classList.add('wrong');
          if (cor) cor.classList.add('correct');
        });
        const pct = Math.round((score/course.quiz.length)*100);
        const passed = pct >= 70;
        const sess = AO_EDUCA.session.get();
  
        const resultEl = document.createElement('div');
        resultEl.className = `mt-4 p-4 rounded-3 text-center ${passed?'':''}`;
        resultEl.style.background = passed ? '#E8F5E9' : '#FBE9E7';
        resultEl.innerHTML = `
          <div style="font-size:56px;margin-bottom:16px">${passed?'🏆':'📚'}</div>
          <h3 style="font-family:var(--font-display);font-weight:800;color:${passed?'#1B5E20':'#BF360C'}">${pct}% — ${passed?'Aprovado!':'Continue estudando'}</h3>
          <p style="color:var(--gray-600);margin:12px 0">${score} de ${course.quiz.length} respostas corretas</p>
          ${passed ? `<button class="btn-card-certificate mt-2" onclick="AO_EDUCA.render.completeCourse()">🎓 Obter Certificado</button>` : `<button class="btn-card-continue mt-2" onclick="AO_EDUCA.app.showPage('course-view','${course.id}')">Rever as Aulas</button>`}`;
        document.getElementById('quizSubmitBtn').replaceWith(resultEl);
      },
  
      completeCourse() {
        const sess = AO_EDUCA.session.get();
        AO_EDUCA.courses.complete(sess.userId, AO_EDUCA.app.currentCourseId);
        AO_EDUCA.ui.showToast('🎉 Parabéns! Curso concluído com sucesso!','success');
        AO_EDUCA.render.showCertificate(AO_EDUCA.app.currentCourseId);
      },
  
      showCertificate(courseId) {
        const sess = AO_EDUCA.session.get();
        const user = AO_EDUCA.users.getById(sess?.userId);
        const course = AO_EDUCA.courses.getById(courseId);
        const cert = user?.certificates?.find(c=>c.courseId===courseId);
        if (!cert || !course) { AO_EDUCA.ui.showToast('Certificado não encontrado.','error'); return; }
  
        const modal = document.createElement('div');
        modal.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,0.85);z-index:9998;display:flex;align-items:center;justify-content:center;padding:20px;overflow-y:auto';
        modal.innerHTML = `
          <div style="max-width:760px;width:100%;position:relative">
            <button onclick="this.closest('[style*=fixed]').remove()" style="position:absolute;top:-40px;right:0;background:none;border:none;color:white;font-size:24px;cursor:pointer">✕</button>
            <div class="certificate-wrap" id="certPrintArea">
              <div class="cert-top-bar"></div>
              <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:28px">
                <div class="cert-logo"><span class="ao">AO</span><span class="edu">_EDUCA</span></div>
                <div class="cert-seal">🎓</div>
              </div>
              <div class="cert-subtitle">Certifica que</div>
              <div class="cert-name">${user.name}</div>
              <div class="cert-subtitle">concluiu com sucesso o curso</div>
              <div class="cert-course">${course.title}</div>
              <div style="margin:20px 0;color:var(--gray-400);font-size:14px">
                Emitido em ${AO_EDUCA.ui.formatDate(cert.issuedAt)} &nbsp;|&nbsp; Duração: ${course.duration} &nbsp;|&nbsp; Instrutor: ${course.instructor}
              </div>
              <div style="margin-top:32px;display:flex;justify-content:space-between;align-items:flex-end">
                <div style="border-top:2px solid var(--black);padding-top:8px;width:180px;text-align:center">
                  <div style="font-weight:700;font-size:13px">${course.instructor}</div>
                  <div style="font-size:12px;color:var(--gray-400)">Instrutor</div>
                </div>
                <div style="text-align:center">
                  <div style="font-size:11px;color:var(--gray-400)">Código de Verificação</div>
                  <div style="font-family:monospace;font-weight:700;font-size:14px;color:var(--red)">${cert.hash}</div>
                </div>
                <div style="border-top:2px solid var(--black);padding-top:8px;width:180px;text-align:center">
                  <div style="font-weight:700;font-size:13px">AO_EDUCA</div>
                  <div style="font-size:12px;color:var(--gray-400)">Plataforma</div>
                </div>
              </div>
            </div>
            <div style="text-align:center;margin-top:16px;display:flex;gap:12px;justify-content:center">
              <button class="btn-card-certificate" onclick="window.print()">🖨️ Imprimir</button>
              <button class="btn-card-enroll" onclick="AO_EDUCA.render.downloadCert('${certPrintArea.outerHTML}','${course.title}')">💾 Guardar PDF</button>
            </div>
          </div>`;
        document.body.appendChild(modal);
      },
  
      downloadCert(html, title) {
        const w = window.open('','_blank');
        w.document.write(`<html><head><title>Certificado - ${title}</title><style>body{font-family:serif;padding:40px}@media print{button{display:none}}</style></head><body>${html}<br><button onclick="window.print()">Imprimir</button></body></html>`);
        w.document.close();
      },
  
      certificates() {
        const sess = AO_EDUCA.session.get();
        const user = AO_EDUCA.users.getById(sess?.userId);
        const el = document.getElementById('certContent');
        if (!el || !user) return;
        const certs = user.certificates || [];
        el.innerHTML = certs.length ? certs.map(cert => {
          const course = AO_EDUCA.courses.getById(cert.courseId);
          return `<div class="col-md-6 mb-3"><div class="card p-4 text-center">
            <div style="font-size:48px;margin-bottom:12px">${course?.image||'🎓'}</div>
            <h5 style="font-family:var(--font-display);font-weight:700">${course?.title||'Curso'}</h5>
            <p style="font-size:13px;color:var(--gray-400)">Emitido em ${AO_EDUCA.ui.formatDate(cert.issuedAt)}</p>
            <p style="font-family:monospace;font-size:12px;color:var(--red)">${cert.hash}</p>
            <button class="btn-card-certificate" onclick="AO_EDUCA.render.showCertificate('${cert.courseId}')">Ver Certificado</button>
          </div></div>`;
        }).join('') : `<div class="col-12 text-center py-5"><p class="text-muted">Ainda não tem certificados. Conclua um curso para obter o seu!</p><button class="btn-card-enroll" onclick="AO_EDUCA.app.showPage('courses')">Explorar Cursos</button></div>`;
      },
  
      adminPanel() {
        const sess = AO_EDUCA.session.get();
        if (!sess || sess.role !== 'admin') { AO_EDUCA.app.showPage('home'); return; }
        const users = AO_EDUCA.users.getAll().filter(u=>u.role!=='admin');
        const courses = AO_EDUCA.courses.getAll();
        const logs = AO_EDUCA.audit.getAll().slice(0,20);
  
        document.getElementById('adminStats').innerHTML = `
          <div class="col-6 col-md-3 mb-3"><div class="stat-card"><div class="stat-num text-red">${users.length}</div><div class="stat-label">Utilizadores</div></div></div>
          <div class="col-6 col-md-3 mb-3"><div class="stat-card"><div class="stat-num text-gold">${courses.length}</div><div class="stat-label">Cursos</div></div></div>
          <div class="col-6 col-md-3 mb-3"><div class="stat-card"><div class="stat-num" style="color:var(--success)">${users.reduce((a,u)=>(a+u.completedCourses?.length||0),0)}</div><div class="stat-label">Conclusões</div></div></div>
          <div class="col-6 col-md-3 mb-3"><div class="stat-card"><div class="stat-num">${users.reduce((a,u)=>(a+u.enrolledCourses?.length||0),0)}</div><div class="stat-label">Inscrições</div></div></div>`;
  
        document.getElementById('adminUsersTable').innerHTML = `
          <table><thead><tr><th>Nome</th><th>Email</th><th>Província</th><th>Inscrições</th><th>Certificados</th><th>Estado</th><th>Acções</th></tr></thead>
          <tbody>${users.map(u=>`<tr>
            <td><strong>${u.name}</strong></td><td>${u.email}</td><td>${u.province||'—'}</td>
            <td>${u.enrolledCourses?.length||0}</td><td>${u.certificates?.length||0}</td>
            <td><span class="status-badge ${u.active?'status-active':'status-inactive'}">${u.active?'Activo':'Inactivo'}</span></td>
            <td><button onclick="AO_EDUCA.actions.toggleUser('${u.id}')" style="background:${u.active?'#FBE9E7':'#E8F5E9'};border:none;border-radius:6px;padding:4px 10px;cursor:pointer;font-size:12px;font-weight:600">${u.active?'Desactivar':'Activar'}</button></td>
          </tr>`).join('')}</tbody></table>`;
  
        document.getElementById('adminAuditLog').innerHTML = `
          <table><thead><tr><th>Ação</th><th>Utilizador</th><th>Detalhe</th><th>Quando</th></tr></thead>
          <tbody>${logs.map(l=>`<tr><td><span style="font-size:11px;font-weight:700;padding:3px 8px;background:var(--gray-100);border-radius:4px">${l.action}</span></td>
            <td style="font-size:13px">${l.userId}</td><td style="font-size:13px">${l.detail}</td>
            <td style="font-size:12px;color:var(--gray-400)">${AO_EDUCA.ui.timeAgo(l.timestamp)}</td></tr>`).join('')}</tbody></table>`;
      }
    },
  
    /* ── ACTIONS ── */
    actions: {
      async loginSubmit() {
        const email = document.getElementById('loginEmail')?.value;
        const password = document.getElementById('loginPassword')?.value;
        if (!email || !password) { AO_EDUCA.ui.showToast('Preencha todos os campos.','error'); return; }
        AO_EDUCA.ui.showSpinner(true);
        try {
          const user = await AO_EDUCA.users.login(email, password);
          AO_EDUCA.session.create(user);
          AO_EDUCA.app.updateNavbar();
          bootstrap.Modal.getInstance(document.getElementById('authModal'))?.hide();
          AO_EDUCA.ui.showToast(`Bem-vindo, ${user.name.split(' ')[0]}! 🇦🇴`,'success');
          if (user.role === 'admin') AO_EDUCA.app.showPage('admin');
          else AO_EDUCA.app.showPage('dashboard');
        } catch(e) { AO_EDUCA.ui.showToast(e.message,'error'); }
        finally { AO_EDUCA.ui.showSpinner(false); }
      },
  
      async registerSubmit() {
        const data = {
          name: document.getElementById('regName')?.value,
          email: document.getElementById('regEmail')?.value,
          password: document.getElementById('regPassword')?.value,
          bi: document.getElementById('regBi')?.value,
          phone: document.getElementById('regPhone')?.value,
          province: document.getElementById('regProvince')?.value,
        };
        const confirm = document.getElementById('regConfirm')?.value;
        if (data.password !== confirm) { AO_EDUCA.ui.showToast('Senhas não coincidem.','error'); return; }
        AO_EDUCA.ui.showSpinner(true);
        try {
          const user = await AO_EDUCA.users.register(data);
          AO_EDUCA.session.create(user);
          AO_EDUCA.app.updateNavbar();
          bootstrap.Modal.getInstance(document.getElementById('authModal'))?.hide();
          AO_EDUCA.ui.showToast('Conta criada com sucesso! Bem-vindo(a)! 🎉','success');
          AO_EDUCA.app.showPage('courses');
        } catch(e) { AO_EDUCA.ui.showToast(e.message,'error'); }
        finally { AO_EDUCA.ui.showSpinner(false); }
      },
  
      enrollCourse(courseId) {
        const sess = AO_EDUCA.session.get();
        if (!sess) { new bootstrap.Modal(document.getElementById('authModal')).show(); return; }
        AO_EDUCA.courses.enroll(sess.userId, courseId);
        AO_EDUCA.ui.showToast('Inscrito com sucesso! ✅','success');
        AO_EDUCA.render.coursesCatalog();
        AO_EDUCA.app.showPage('course-view', courseId);
      },
  
      openCourse(courseId) {
        const sess = AO_EDUCA.session.get();
        if (!sess) { new bootstrap.Modal(document.getElementById('authModal')).show(); return; }
        const user = AO_EDUCA.users.getById(sess.userId);
        if (user?.enrolledCourses?.includes(courseId)) AO_EDUCA.app.showPage('course-view', courseId);
        else AO_EDUCA.actions.enrollCourse(courseId);
      },
  
      toggleUser(userId) {
        const user = AO_EDUCA.users.getById(userId);
        if (!user) return;
        AO_EDUCA.users.update(userId, { active: !user.active });
        AO_EDUCA.audit.log('ADMIN', AO_EDUCA.session.get()?.userId, `Utilizador ${userId} ${user.active?'desactivado':'activado'}`);
        AO_EDUCA.render.adminPanel();
        AO_EDUCA.ui.showToast(`Utilizador ${user.active?'desactivado':'activado'}.`,'info');
      },
  
      exportData() {
        const sess = AO_EDUCA.session.get();
        if (sess?.role !== 'admin') return;
        const data = {
          users: AO_EDUCA.users.getAll(),
          courses: AO_EDUCA.courses.getAll(),
          audit: AO_EDUCA.audit.getAll(),
          exportedAt: new Date().toISOString(),
          exportedBy: sess.email
        };
        const blob = new Blob([JSON.stringify(data, null, 2)], {type:'application/json'});
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a'); a.href=url; a.download=`aoeduca_backup_${Date.now()}.json`; a.click();
        AO_EDUCA.audit.log('EXPORT', sess.userId, 'Dados exportados');
      }
    }
  };
  
  // Auto-init
  document.addEventListener('DOMContentLoaded', () => AO_EDUCA.app.init());
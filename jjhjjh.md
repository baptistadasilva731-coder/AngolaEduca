# AO_EDUCA — Plataforma de Cursos Gratuitos para Angola
**Versão 1.0 | HTML + CSS + Bootstrap + JavaScript**

---

## 📁 Estrutura de Ficheiros
```
angola-cursos/
├── index.html          ← Ficheiro principal (abrir este)
├── css/
│   └── style.css       ← Todos os estilos
├── js/
│   └── app.js          ← Lógica completa + segurança + dados
└── README.md           ← Este ficheiro
```

---

## 🚀 Como Usar

### Opção 1 — Abrir directamente
Basta abrir o ficheiro `index.html` num browser moderno (Chrome, Firefox, Edge).

### Opção 2 — Servidor local (recomendado)
```bash
# Com Python
python3 -m http.server 8080
# Abrir: http://localhost:8080

# Com Node.js
npx serve .
```

---

## 🔐 Credenciais de Acesso

### Administrador
- **Email:** admin@aoeduca.ao
- **Senha:** Admin@2024

### Aluno (criar conta nova)
- Registar com qualquer email válido
- Senha: mínimo 8 caracteres, 1 maiúscula, 1 número
- BI formato angolano: 9 dígitos + 2 letras (ex: 000000000AA)

---

## ✅ Funcionalidades

### Aluno (Utilizador Normal)
- ✅ Registo com validação de BI angolano
- ✅ Login com protecção contra brute-force (bloqueio após 5 tentativas)
- ✅ Dashboard personalizado
- ✅ Catálogo de 6 cursos gratuitos
- ✅ Filtros por categoria
- ✅ Sistema de progresso por aula
- ✅ Quiz de avaliação final
- ✅ Certificado digital ao concluir (código de verificação único)
- ✅ Impressão/download do certificado

### Administrador
- ✅ Painel de gestão de utilizadores
- ✅ Estatísticas em tempo real
- ✅ Activar/desactivar utilizadores
- ✅ Adicionar novos cursos
- ✅ Log de auditoria completo
- ✅ Exportar dados (JSON)

---

## 🔒 Segurança Implementada

| Medida | Detalhe |
|--------|---------|
| Encriptação de dados | XOR + Base64 em todos os dados no localStorage |
| Hash de passwords | SHA-256 com salt único |
| Brute-force protection | Bloqueio 15 min após 5 tentativas falhadas |
| Session timeout | Sessões expiram após 30 minutos de inactividade |
| Validação de inputs | Sanitização contra XSS em todos os campos |
| Auditoria | Registo de todas as acções críticas |
| Tokens seguros | Geração criptográfica via `crypto.getRandomValues` |
| Validação de BI | Formato angolano obrigatório no registo |
| Roles | Separação estrita Admin / Aluno |

---

## 📚 Cursos Disponíveis
1. 🐍 Programação com Python (Tecnologia)
2. 📱 Marketing Digital em Angola (Negócios)
3. 🇬🇧 Inglês para Negócios (Idiomas)
4. 🏥 Saúde Pública e Primeiros Socorros (Saúde)
5. 🎨 Design Gráfico com Canva (Arte)
6. ⚡ Electricidade Básica e Instalações (Engenharia)

---

## 🌐 Compatibilidade
- Chrome 90+ ✅
- Firefox 88+ ✅
- Edge 90+ ✅
- Safari 14+ ✅
- Mobile (responsive) ✅

---

## 📝 Notas Técnicas
- Todos os dados são guardados localmente no browser (localStorage encriptado)
- Não requer servidor backend ou base de dados externa
- Para produção real: integrar com backend (Node.js/PHP) e base de dados real
- Os certificados podem ser impressos directamente pelo browser
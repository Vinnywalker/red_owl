# Red Owl — Automated Cyber Investigation

Aplicação acadêmica de apoio à triagem de arquivos EML e JSON e de orientação metodológica em investigação cibernética OSINT. No uso local, casos ficam em SQLite no computador do perito. O pacote também pode ser publicado como demonstração gratuita; nesse modo, os casos ficam em PostgreSQL hospedado e não devem conter evidências reais ou identificáveis.

## Funcionalidades implementadas

- Login com Google (somente identidade básica) e conta local com senha Argon2id para compatibilidade; sessão controlada pelo backend.
- Exclusão de conta com confirmação explícita; remove os casos salvos e encerra as sessões vinculadas.
- Termos de Uso exibidos no cadastro; versão e data/hora do aceite são armazenadas localmente.
- Dashboard com indicadores da análise atual e acesso aos casos salvos por conta.
- Salvamento explícito de resultados e etapa atual por caso; o mesmo caso pode ser atualizado e a etapa alterada depois.
- Upload e validação de `.eml` e `.json`, limite de 10 MB.
- Cálculo local do SHA-256 do arquivo recebido e de anexos EML; resultados só ficam persistidos se o usuário salvar o caso.
- EML: cabeçalhos selecionados, Authentication-Results, estrutura MIME, texto plano/HTML, recursos, anexos, indicadores e datas de `Date`/`Received`.
- JSON: validação de sintaxe, percurso recursivo de campos e arrays, caminho de origem por indicador.
- Extração contextual de e-mails, domínios, URLs, IPv4/IPv6, hashes e datas candidatas.
- Correlações internas explicadas, linha do tempo e rótulos Observado/Derivado.
- Exportação de resultados em JSON e relatório HTML.
- Guia operacional interativo em oito etapas, biblioteca de fontes, dicas e glossário.
- Links OSINT são manuais; o backend não acessa fontes externas nem abre URLs do arquivo.
- A API não mantém os arquivos originais. O FastAPI pode usar armazenamento temporário durante o recebimento e o fecha ao final do processamento. Resultados só são persistidos quando o usuário escolhe “Salvar caso”.

## Tecnologias

- Frontend: React, TypeScript, Vite e CSS próprio.
- Backend: Python, FastAPI, SQLite local ou PostgreSQL hospedado, psycopg, biblioteca padrão `email`, `argon2-cffi` e `google-auth`.
- Deploy de demonstração: Docker em Render e PostgreSQL do Supabase (planos gratuitos).
- Testes: pytest e HTTPX.

## Estrutura

```text
red owl/
  backend/
    analyzer.py       análise local EML/JSON
    local_store.py    contas, sessões e casos SQLite
    main.py           API FastAPI
    tests/            testes da API e do analisador
    requirements-dev.txt
  .env                 GOOGLE_CLIENT_ID (criado a partir de .env.example)
  Dockerfile           build único do frontend e backend
  render.yaml          serviço web de demonstração no Render
  frontend/
    src/App.tsx       navegação e páginas do MVP
    src/styles.css    identidade visual responsiva
    public/termos-de-uso.html  Termos de Uso apresentados no cadastro
    vite.config.ts    proxy local /api
  %LOCALAPPDATA%/RedOwl/
    redowl.sqlite3    banco local da aplicação
```

## Instalação e execução

### Backend (PowerShell)

```powershell
cd "C:\red owl\backend"
& "..\.venv\Scripts\python.exe" -m pip install -r requirements-dev.txt
& "..\.venv\Scripts\python.exe" -m uvicorn main:app --reload --host 127.0.0.1 --port 8000 --env-file ..\.env
```

Para ativar o login Google, copie `.env.example` para `.env` na raiz e substitua `GOOGLE_CLIENT_ID` pelo ID público de um cliente OAuth do tipo Aplicativo da Web. No Google Cloud Console, cadastre as origens JavaScript `http://localhost:5173` e `http://127.0.0.1:5173`. Se a tela de consentimento estiver em modo de teste, adicione as contas Google que usarão a aplicação como usuários de teste. Não é necessário Client Secret nem escopo do Gmail: o Red Owl usa apenas login (openid, e-mail e perfil básico), sem ler a caixa de entrada.

O token de login é verificado no backend e não é armazenado. Sem `DATABASE_URL`, o SQLite fica em `%LOCALAPPDATA%\RedOwl\redowl.sqlite3`. Com `DATABASE_URL`, a aplicação usa o PostgreSQL informado; isso não migra automaticamente casos já existentes no SQLite. O Google não recebe arquivos, resultados, indicadores ou etapas dos casos.

A API fica em `http://127.0.0.1:8000`; documentação local em `/docs`; saúde em `/api/health`.

### Frontend (outra janela do terminal)

```powershell
cd "C:\red owl\frontend"
.\iniciar-frontend.cmd
```

Abra o endereço local mostrado pelo Vite (normalmente `http://127.0.0.1:5173`). O proxy encaminha `/api` para o backend.

## Hospedagem gratuita para demonstração

O repositório inclui um `Dockerfile` que compila o React e serve o frontend pela mesma aplicação FastAPI, além de um `render.yaml` para criar um serviço web gratuito no Render. O banco fica no PostgreSQL gratuito do Supabase; o SQLite do Render não é usado porque o sistema de arquivos do serviço gratuito é temporário.

1. Envie o projeto para um repositório GitHub **sem incluir `.env`**.
2. Crie um projeto Supabase Free. Em **Connect**, copie a conexão **Session pooler** (porta 5432) e mantenha SSL (`sslmode=require`). Ela funciona em redes IPv4 e suporta as sessões PostgreSQL usadas pelo backend. [Guia oficial de conexão Supabase](https://supabase.com/docs/guides/database/connecting-to-postgres).
3. No Render, crie um Blueprint a partir do repositório e use o `render.yaml`. Preencha `DATABASE_URL` com a conexão do Supabase; o Client ID público do Google já está no Blueprint.
4. Depois que o Render criar o endereço `https://...onrender.com`, adicione essa origem JavaScript ao cliente OAuth no Google Cloud Console e redeploy/recarregue a página.
5. A primeira inicialização cria as tabelas no PostgreSQL. Contas e casos da base SQLite local **não são copiados** para a nuvem.

O modo hospedado identifica-se como demonstração e mostra um aviso antes do uso: envie somente dados fictícios ou sanitizados. O Render gratuito pode dormir após 15 minutos sem tráfego e levar cerca de um minuto para acordar. Seu disco é temporário. O projeto Supabase gratuito inclui 500 MB, pode pausar após uma semana de inatividade e não inclui backups automáticos. Esses planos servem para uma apresentação ou protótipo; não são adequados para armazenar evidências periciais reais ou garantir disponibilidade. [Limites gratuitos do Render](https://render.com/docs/free) · [Plano gratuito do Supabase](https://supabase.com/pricing) · [Pausa por inatividade](https://supabase.com/docs/guides/platform/free-project-pausing).

### Testes do backend

```powershell
cd "C:\red owl\backend"
& "..\.venv\Scripts\python.exe" -m pip install -r requirements-dev.txt
& "..\.venv\Scripts\python.exe" -m pytest -q
```

## Segurança e limites

- Extensão permitida é conferida no servidor; tamanho máximo é 10 MiB.
- Nome enviado é reduzido a basename seguro antes de aparecer nos resultados.
- Os arquivos originais não são gravados pelo Red Owl. O multipart usa o spool temporário gerenciado pelo FastAPI, fechado após a requisição.
- No modo local, resultados ficam fora do projeto, em `%LOCALAPPDATA%\RedOwl\redowl.sqlite3`. No modo hospedado, resultados salvos são enviados ao PostgreSQL remoto. Em ambos, a gravação depende de ação explícita do usuário.
- Senhas e códigos de recuperação locais são armazenados com hash Argon2id; o código tem uso único e invalida sessões quando redefine a senha. O token Google é verificado no servidor e a conta é identificada pelo `sub` estável do Google, sem vínculo automático por e-mail. As sessões usam cookie `HttpOnly`, `SameSite=Strict`, 30 minutos de inatividade e limite absoluto de 8 horas.
- HTML é lido como texto por parser passivo; scripts, imagens remotas e URLs não são carregados.
- Anexos são decodificados em memória apenas para medir e calcular hash; não são executados nem gravados.
- Não há validação DNS/criptográfica de SPF, DKIM ou DMARC, varredura ativa, análise dinâmica de malware ou pontuação de risco.
- Sugestões de fonte não significam que uma consulta foi feita.
- Indicadores e datas extraídos precisam de revisão humana. A ferramenta não determina se uma evidência é maliciosa ou legítima e não produz laudo pericial.
- As consultas a fontes externas permanecem manuais; verifique disponibilidade, política e escopo antes de enviar indicadores.

## Decisões arquiteturais

1. SQLite local para salvar casos sob ação explícita do usuário; sem serviço de banco remoto.
2. Sem enriquecimento externo automatizado ou transmissão de indicadores.
3. Correlação limitada a relações demonstráveis dentro do arquivo atual; sem grafo avançado.

## Limitações conhecidas

- Análise de arquivos de até 10 MiB mantidos em memória durante a requisição.
- Extração de datas no corpo é indicativa e não interpreta idioma/formato arbitrário.
- Indicadores com codificações incomuns, conteúdo comprimido, anexos encapsulados ou JSON excessivamente peculiar podem não ser reconhecidos.
- Contas e casos ficam locais e não são sincronizados entre usuários/dispositivos. Contas locais podem usar código de recuperação de uso único; contas criadas pelo Google recuperam acesso pela própria conta Google. O hash da senha usa Argon2id; a senha não é chave de criptografia do banco.
- O arquivo SQLite não é criptografado pela senha do aplicativo. Habilite a criptografia do dispositivo e proteja backups; BitLocker/Criptografia do dispositivo são opções no Windows quando disponíveis.
- Os resultados salvos podem conter cabeçalhos, campos e indicadores sensíveis. Salve apenas o necessário e remova os casos quando não forem mais necessários; a remoção no aplicativo não apaga cópias de segurança do sistema.
- Links externos abrem somente quando o usuário os escolhe.




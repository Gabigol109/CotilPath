# API de contas do CotilPath (cadastro e login)

O site fica no GitHub Pages (só arquivos estáticos) e **não pode** falar direto com o MySQL: qualquer usuário e senha
colocados no JavaScript do site ficariam públicos. Por isso existe esta API em Node: o site chama a API, e **só a API**
conhece a senha do banco, que fica em variáveis de ambiente no servidor, fora do GitHub.

```
navegador (GitHub Pages)  --HTTPS-->  API (esta pasta, em um servidor)  --->  MySQL
```

## Rotas
| Método | Rota | O que faz |
|---|---|---|
| POST | `/api/auth/register` | cria conta (`nome`, `email`, `senha`, `vestibular`, `curso`) e já devolve a sessão |
| POST | `/api/auth/login` | entra (`email`, `senha`) |
| GET | `/api/auth/me` | devolve o usuário da sessão (cabeçalho `Authorization: Bearer <token>`) |
| GET | `/api/saude` | teste de que a API está no ar |

## Rodar no seu computador
1. `cd server && npm install`
2. `cp .env.example .env` e preencha (host, usuário, senha e nome do banco; `JWT_SECRET` com 32+ caracteres).
   Para testar com o site local, coloque também a origem dele, por exemplo `ALLOWED_ORIGINS=http://localhost:8080`.
3. `npm start` (a tabela `usuarios` é criada sozinha; se o usuário do banco não puder criar tabelas, rode `schema.sql`).
4. Em `config.js` (raiz do projeto) coloque `window.COTILPATH_API = 'http://localhost:3000';` e abra o site por um servidor
   local (`python3 -m http.server 8080`).

## Publicar (exemplo: Render)
1. Suba o repositório no GitHub (o `.gitignore` já impede o envio de `.env` e `node_modules`).
2. No Render: **New > Web Service**, escolha o repositório, **Root Directory** `server`, **Build** `npm install`, **Start** `npm start`.
3. Em **Environment**, cadastre as variáveis do `.env.example` com os valores reais
   (`ALLOWED_ORIGINS=https://gabigol109.github.io`, `TRUST_PROXY=1`). Os valores reais ficam só no painel do serviço.
4. Copie o endereço que o Render gerar (https://...onrender.com) para `config.js`, faça commit e o Pages atualiza.
5. Outras opções com o mesmo passo a passo: Railway, Fly.io ou uma VPS com `pm2` e HTTPS (Caddy/Nginx).

**Atenção:** o MySQL precisa aceitar conexões do lugar onde a API roda. Se ele só aceita conexões de dentro da rede da
escola/faculdade, a API precisa rodar lá dentro, ou o banco precisa estar em um MySQL na nuvem.
Planos gratuitos costumam "dormir" quando ficam parados: o primeiro login depois de um tempo pode demorar.

## Publicar na Vercel
- **Root Directory:** `server`. **Application Preset:** Express (detectado sozinho; sem build command nem output directory).
- **Environment Variables:** as mesmas do `.env.example` (`DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_SSL`,
  `JWT_SECRET`, `ALLOWED_ORIGINS`, `TRUST_PROXY=1`). Marque `DB_PASSWORD` e `JWT_SECRET` como Sensitive e faça **Redeploy**
  depois de mudar qualquer variável.
- A Vercel não tem IP fixo no plano gratuito: o MySQL precisa aceitar conexões de fora (use `DB_SSL=true` se ele suportar TLS).
- Se aparecer `Too many connections`, reduza `connectionLimit` no `server.js` (por exemplo, para 3).

## Diagnóstico
Abra `https://SEU-ENDERECO/api/saude`:
- `{"ok":true}`: tudo certo.
- `503` com `"motivo":"configuracao"`: falta alguma variável de ambiente (o log diz quais) ou o `JWT_SECRET` tem menos de 32 caracteres.
- `503` com `"motivo":"banco"`: a API não conseguiu falar com o MySQL. O log mostra o código do erro:
  - `ECONNREFUSED`, `ETIMEDOUT`, `ENOTFOUND`: endereço/porta errados ou o MySQL não aceita conexões de fora.
  - `ER_ACCESS_DENIED_ERROR`: usuário ou senha errados.
  - `ER_HOST_NOT_PRIVILEGED` / `ER_HOST_IS_BLOCKED`: o usuário não tem permissão para conectar desse endereço.
  - `ER_BAD_DB_ERROR`: o nome do banco está errado.
  - `HANDSHAKE_SSL_ERROR` ou erros de TLS: ajuste `DB_SSL`.
  - `ER_CON_COUNT_ERROR` / `ER_USER_LIMIT_REACHED`: conexões demais; reduza `connectionLimit`.
- A API tenta de novo sozinha a cada 5 segundos: corrigido o problema, não precisa reiniciar.
- Os detalhes (e nunca a senha) aparecem só nos logs do servidor (na Vercel: aba **Logs** do deploy).

## Segurança (o que já está feito)
- Senhas guardadas com **scrypt** + sal único por usuário; a senha em si nunca é gravada nem registrada em log.
- Consultas SQL sempre com parâmetros (sem montar SQL com texto do usuário).
- Sessão por token assinado (HS256, 7 dias, emissor verificado); o `JWT_SECRET` só existe no servidor.
- Bloqueio de 15 min na conta após 8 senhas erradas seguidas, mais limite de requisições por IP (folgado, porque
  turmas inteiras costumam sair pelo mesmo IP da escola).
- Resposta igual para "e-mail inexistente" e "senha errada", com tempo parecido, para não revelar quem tem conta.
- CORS só para os sites listados em `ALLOWED_ORIGINS`; cabeçalhos de segurança (helmet); corpo limitado a 10 KB.
- Validação no servidor de todos os campos (o navegador não é confiável); nomes/cursos com `<`, `>` ou aspas são recusados.

## O que NÃO está incluído (próximos passos)
- Recuperação de senha por e-mail e confirmação de e-mail (precisam de um serviço de envio de e-mail).
- Trocar a senha logado e "sair de todos os aparelhos".
- Guardar o progresso dos alunos no banco (hoje as provas ficam no navegador de cada aluno, separadas por conta).

## Importante sobre o `.env`
Nunca envie o `.env` para o GitHub. Se uma senha de banco já foi compartilhada (em chat, print, commit), troque-a.

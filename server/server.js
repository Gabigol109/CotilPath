'use strict';
/*
  API de contas do CotilPath (cadastro e login) em cima do MySQL.
  O site (GitHub Pages) NUNCA fala com o banco: ele chama esta API, e só a API conhece a senha do banco.
  Todos os segredos vêm de variáveis de ambiente (arquivo .env no servidor, fora do Git). Veja .env.example.
*/
require('dotenv').config({ quiet: true });
const crypto = require('crypto');
const { promisify } = require('util');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');

const scrypt = promisify(crypto.scrypt);
const env = process.env;

/* ---------- Configuração ---------- */
const faltando = ['DB_HOST', 'DB_NAME', 'DB_USER', 'DB_PASSWORD', 'JWT_SECRET', 'ALLOWED_ORIGINS'].filter(k => !env[k]);
if (faltando.length) {
  console.error('Faltam variáveis de ambiente: ' + faltando.join(', ') + '. Copie .env.example para .env e preencha.');
  process.exit(1);
}
if (env.JWT_SECRET.length < 32) {
  console.error('JWT_SECRET precisa ter pelo menos 32 caracteres. Gere um com: node -e "console.log(require(\'crypto\').randomBytes(48).toString(\'hex\'))"');
  process.exit(1);
}
const ORIGENS = env.ALLOWED_ORIGINS.split(',').map(s => s.trim().replace(/\/+$/, '')).filter(Boolean);
const PORTA = Number(env.PORT || 3000);
const MAX_FALHAS = 8;                 // erros de senha seguidos numa conta antes de bloquear
const BLOQUEIO_MS = 15 * 60 * 1000;   // duração do bloqueio da conta
const TOKEN_VALIDADE = '7d';

const pool = mysql.createPool({
  host: env.DB_HOST,
  port: Number(env.DB_PORT || 3306),
  user: env.DB_USER,
  password: env.DB_PASSWORD,
  database: env.DB_NAME,
  charset: 'utf8mb4',
  timezone: 'Z',                       // datas sempre em UTC
  waitForConnections: true,
  connectionLimit: 10,
  connectTimeout: 10000,
  ssl: env.DB_SSL === 'true' ? { minVersion: 'TLSv1.2', rejectUnauthorized: env.DB_SSL_VERIFY !== 'false' } : undefined
});

const SCHEMA = `CREATE TABLE IF NOT EXISTS usuarios (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  nome VARCHAR(80) NOT NULL,
  email VARCHAR(190) NOT NULL,
  senha_hash VARCHAR(255) NOT NULL,
  vestibular VARCHAR(40) NOT NULL DEFAULT '',
  curso VARCHAR(80) NOT NULL DEFAULT '',
  tentativas_falhas SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  bloqueado_ate DATETIME NULL DEFAULT NULL,
  criado_em DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  ultimo_login DATETIME NULL DEFAULT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_usuarios_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`;

/* ---------- Senhas: scrypt (nativo do Node), com sal único por usuário ---------- */
const SCRYPT = { N: 2 ** 15, r: 8, p: 3 };
const maxmem = 256 * SCRYPT.N * SCRYPT.r;
async function gerarHash(senha) {
  const sal = crypto.randomBytes(16);
  const chave = await scrypt(senha, sal, 64, { ...SCRYPT, maxmem });
  return ['scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p, sal.toString('base64'), chave.toString('base64')].join('$');
}
async function conferirHash(senha, guardado) {
  const [alg, N, r, p, sal, chave] = String(guardado).split('$');
  if (alg !== 'scrypt' || !chave) return false;
  const esperado = Buffer.from(chave, 'base64');
  const obtido = await scrypt(senha, Buffer.from(sal, 'base64'), esperado.length,
    { N: +N, r: +r, p: +p, maxmem: 256 * +N * +r });
  return obtido.length === esperado.length && crypto.timingSafeEqual(obtido, esperado);
}
let HASH_FALSO = null; // usado quando o e-mail não existe, para o tempo de resposta não revelar quem tem conta

/* ---------- Validação ---------- */
const SENHAS_FRACAS = new Set(['12345678', '123456789', '1234567890', '87654321', 'password', 'password1', 'senha123',
  'senha1234', 'qwerty123', 'qwertyuiop', '11111111', '00000000', 'abcd1234', 'abc12345', 'iloveyou', 'cotilpath']);
const RE_NOME = /^[\p{L}\p{M}][\p{L}\p{M}' .-]{1,79}$/u;
const RE_EMAIL = /^[^\s@<>"'\\]+@[^\s@<>"'\\]+\.[^\s@<>"'\\]{2,}$/;
const RE_TEXTO = /^[\p{L}\p{N}\p{M} ,.'()/&+–-]{1,80}$/u; // curso e vestibular: sem < > " e afins

const texto = v => (typeof v === 'string' ? v.normalize('NFC').trim().replace(/\s+/g, ' ') : '');
function validarCadastro(b) {
  const nome = texto(b.nome), email = texto(b.email).toLowerCase(), senha = typeof b.senha === 'string' ? b.senha : '';
  const vestibular = texto(b.vestibular), curso = texto(b.curso);
  if (!RE_NOME.test(nome)) return { erro: 'Informe seu nome (2 a 80 letras).' };
  if (email.length > 190 || !RE_EMAIL.test(email)) return { erro: 'Informe um e-mail válido.' };
  if (senha.length < 8 || senha.length > 128) return { erro: 'A senha deve ter de 8 a 128 caracteres.' };
  if (SENHAS_FRACAS.has(senha.toLowerCase()) || senha.toLowerCase() === email || /^(.)\1+$/.test(senha))
    return { erro: 'Essa senha é muito fácil de adivinhar. Escolha outra.' };
  if (!RE_TEXTO.test(vestibular) || vestibular.length > 40) return { erro: 'Escolha o vestibular alvo.' };
  if (!RE_TEXTO.test(curso)) return { erro: 'Escolha o curso desejado.' };
  return { nome, email, senha, vestibular, curso };
}

const publico = u => ({ id: Number(u.id), nome: u.nome, email: u.email, vestibular: u.vestibular, curso: u.curso });
const emitirToken = u => jwt.sign({ sub: String(u.id) }, env.JWT_SECRET, { algorithm: 'HS256', expiresIn: TOKEN_VALIDADE, issuer: 'cotilpath' });

/* ---------- App ---------- */
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', Number(env.TRUST_PROXY || 0)); // atrás de proxy (Render, Railway...): TRUST_PROXY=1
app.use(helmet());
app.use(cors({
  origin: (origem, cb) => cb(null, !origem || ORIGENS.includes(origem)),
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  maxAge: 600
}));
app.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
app.use(express.json({ limit: '10kb' }));

// Escolas costumam sair por um IP só; por isso os limites por IP são folgados.
// A proteção forte contra chute de senha é o bloqueio por conta (MAX_FALHAS), mais abaixo.
const aviso = { erro: 'Muitas tentativas. Aguarde alguns minutos e tente de novo.' };
const limite = (minutos, max) => rateLimit({ windowMs: minutos * 60 * 1000, limit: max, standardHeaders: 'draft-7', legacyHeaders: false, message: aviso });
app.use('/api/', limite(15, 600));
const limiteLogin = limite(15, 200);
const limiteCadastro = limite(60, 60);

const ah = fn => (req, res, next) => fn(req, res, next).catch(next);

app.get('/api/saude', (req, res) => res.json({ ok: true }));

app.post('/api/auth/register', limiteCadastro, ah(async (req, res) => {
  const d = validarCadastro(req.body || {});
  if (d.erro) return res.status(400).json({ erro: d.erro });
  const hash = await gerarHash(d.senha);
  try {
    const [r] = await pool.execute(
      'INSERT INTO usuarios (nome, email, senha_hash, vestibular, curso) VALUES (?, ?, ?, ?, ?)',
      [d.nome, d.email, hash, d.vestibular, d.curso]);
    const u = { id: r.insertId, nome: d.nome, email: d.email, vestibular: d.vestibular, curso: d.curso };
    res.status(201).json({ token: emitirToken(u), usuario: publico(u) });
  } catch (e) {
    if (e && e.code === 'ER_DUP_ENTRY') return res.status(409).json({ erro: 'Este e-mail já está cadastrado. Tente entrar.' });
    throw e;
  }
}));

app.post('/api/auth/login', limiteLogin, ah(async (req, res) => {
  const b = req.body || {};
  const email = texto(b.email).toLowerCase(), senha = typeof b.senha === 'string' ? b.senha : '';
  if (!email || email.length > 190 || !senha || senha.length > 128) return res.status(400).json({ erro: 'Informe e-mail e senha.' });
  const [rows] = await pool.execute(
    'SELECT id, nome, email, senha_hash, vestibular, curso, tentativas_falhas, bloqueado_ate FROM usuarios WHERE email = ? LIMIT 1', [email]);
  const u = rows[0];
  const agora = new Date();
  if (u && u.bloqueado_ate && u.bloqueado_ate > agora) {
    await conferirHash(senha, HASH_FALSO); // mesmo custo de uma tentativa normal
    return res.status(429).json({ erro: 'Muitas tentativas erradas nesta conta. Tente de novo em alguns minutos.' });
  }
  const certo = await conferirHash(senha, u ? u.senha_hash : HASH_FALSO);
  if (!u || !certo) {
    if (u) {
      const expirou = u.bloqueado_ate && u.bloqueado_ate <= agora;
      const falhas = (expirou ? 0 : u.tentativas_falhas) + 1;
      await pool.execute('UPDATE usuarios SET tentativas_falhas = ?, bloqueado_ate = ? WHERE id = ?',
        [falhas, falhas >= MAX_FALHAS ? new Date(Date.now() + BLOQUEIO_MS) : null, u.id]);
    }
    return res.status(401).json({ erro: 'E-mail ou senha incorretos.' });
  }
  await pool.execute('UPDATE usuarios SET tentativas_falhas = 0, bloqueado_ate = NULL, ultimo_login = UTC_TIMESTAMP() WHERE id = ?', [u.id]);
  res.json({ token: emitirToken(u), usuario: publico(u) });
}));

function exigirLogin(req, res, next) {
  const m = /^Bearer ([\w-]+\.[\w-]+\.[\w-]+)$/.exec(req.get('Authorization') || '');
  if (!m) return res.status(401).json({ erro: 'Sessão inválida. Entre novamente.' });
  try {
    req.uid = jwt.verify(m[1], env.JWT_SECRET, { algorithms: ['HS256'], issuer: 'cotilpath' }).sub;
    next();
  } catch (_) {
    res.status(401).json({ erro: 'Sessão expirada. Entre novamente.' });
  }
}

app.get('/api/auth/me', exigirLogin, ah(async (req, res) => {
  const [rows] = await pool.execute('SELECT id, nome, email, vestibular, curso FROM usuarios WHERE id = ? LIMIT 1', [req.uid]);
  if (!rows[0]) return res.status(401).json({ erro: 'Sessão inválida. Entre novamente.' });
  res.json({ usuario: publico(rows[0]) });
}));

app.use('/api', (req, res) => res.status(404).json({ erro: 'Rota não encontrada.' }));
app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
  if (err && err.type === 'entity.parse.failed') return res.status(400).json({ erro: 'Requisição inválida.' });
  if (err && err.type === 'entity.too.large') return res.status(413).json({ erro: 'Requisição grande demais.' });
  console.error('Erro:', err && (err.code || err.message)); // nunca imprime corpo, senha nem hash
  res.status(500).json({ erro: 'Erro interno. Tente novamente mais tarde.' });
});

/* ---------- Início ---------- */
(async () => {
  try {
    await pool.query('SELECT 1');
  } catch (e) {
    console.error('Não consegui conectar ao MySQL (' + (e.code || e.message) + '). Confira DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME e se o servidor aceita conexões desta máquina.');
    process.exit(1);
  }
  try { await pool.query(SCHEMA); }
  catch (e) { console.warn('Aviso: não consegui criar a tabela (' + (e.code || e.message) + '). Rode schema.sql manualmente se ela ainda não existir.'); }
  HASH_FALSO = await gerarHash(crypto.randomBytes(18).toString('base64'));
  app.listen(PORTA, () => console.log('API do CotilPath ouvindo na porta ' + PORTA + ' | origens liberadas: ' + ORIGENS.join(', ')));
})();

for (const sinal of ['SIGINT', 'SIGTERM']) process.on(sinal, () => { pool.end().finally(() => process.exit(0)); });

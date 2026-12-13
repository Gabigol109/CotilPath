-- Tabela de usuários do CotilPath. A API cria sozinha ao iniciar (CREATE TABLE IF NOT EXISTS),
-- mas você pode rodar este arquivo manualmente (ex.: phpMyAdmin) se o usuário do banco não tiver permissão de CREATE.
CREATE TABLE IF NOT EXISTS usuarios (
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

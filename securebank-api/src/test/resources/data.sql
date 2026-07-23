-- Deterministic seed data for the exploit tests (H2, PostgreSQL mode).
-- IDs are explicit so tests can reference fixed accounts/users; identity
-- counters are then restarted past the seeded IDs so rows created by tests
-- (loans, accounts, api keys) do not collide.

-- Users (bcrypt hash below is for the password "password123")
INSERT INTO users (id, username, email, password_hash, role, tenant_id, failed_login_attempts, account_locked, created_at, updated_at) VALUES
  (1,  'attacker',  'attacker@securebank.test',  '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy', 'USER', 1, 0, FALSE, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  (2,  'victim_b',  'victim_b@securebank.test',  '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy', 'USER', 1, 0, FALSE, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  (10, 'victim_ten','victim_ten@securebank.test','$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy', 'USER', 1, 0, FALSE, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
ALTER TABLE users ALTER COLUMN id RESTART WITH 1000;

-- Accounts: 1-4 belong to the attacker (id 1); 999 belongs to victim_b (IDOR target)
INSERT INTO accounts (id, account_number, user_id, balance, account_type, status, tenant_id, created_at, updated_at) VALUES
  (1,   'ACC1000000001', 1, 100.00,  'CHECKING',   'ACTIVE', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  (2,   'ACC1000000002', 1, 0.00,    'SAVINGS',    'ACTIVE', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  (3,   'ACC1000000003', 1, 5000.00, 'CHECKING',   'ACTIVE', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  (4,   'ACC1000000004', 1, 0.00,    'SAVINGS',    'ACTIVE', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  (999, 'ACC1000000999', 2, 750.00,  'CHECKING',   'ACTIVE', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
ALTER TABLE accounts ALTER COLUMN id RESTART WITH 1000;

-- Transactions with 'test' in the description so the SQLi search returns rows
INSERT INTO transactions (id, from_account_id, to_account_id, amount, description, transaction_type, status, tenant_id, created_at, updated_at) VALUES
  (1, 1, 2, 25.00, 'test transaction one', 'TRANSFER', 'COMPLETED', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  (2, 3, 4, 50.00, 'grocery test',         'TRANSFER', 'COMPLETED', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
ALTER TABLE transactions ALTER COLUMN id RESTART WITH 1000;

-- API key owned by victim_b (id 2) -> revoke-by-id IDOR target
INSERT INTO api_keys (id, user_id, key_hash, permissions_json, is_active, tenant_id, created_at) VALUES
  (1, 2, 'sk_victimplaintextkey', 'read', TRUE, 1, CURRENT_TIMESTAMP);
ALTER TABLE api_keys ALTER COLUMN id RESTART WITH 1000;

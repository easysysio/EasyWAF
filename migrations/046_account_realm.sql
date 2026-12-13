-- =========================================================
-- 046 — management accounts whose password is in a directory
--
-- An account names the directory realm that is asked for its password at
-- each sign-in, and holds no hash of its own (password_hash is ''). NULL is
-- an account whose password is kept here, which is every account before this.
--
-- A realm an account signs in with cannot be deleted from under it: the
-- account would be left with no way to sign in.
-- =========================================================

ALTER TABLE users ADD COLUMN realm_id INTEGER REFERENCES auth_realms(id) ON DELETE RESTRICT;

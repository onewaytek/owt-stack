-- owt-accounts 0012: the sign-in link lifetime CHECK in hours, not days.
-- Copy this file into the app's migrations directory as its next unused version,
-- unaltered, if the app keeps copies.
--
-- 0003's `sign_in_links_lifetime` bounds a link by `created_at + interval '30 days'`,
-- and adding days to a timestamptz follows the session's time zone (30 days across a
-- DST change is 719 or 721 hours). An interval in hours is the same span in every
-- zone: 720 hours, owt_accounts::links::MAX_TTL. The constraint keeps its name, so
-- nothing else takes one.
--
-- Rolling deploys: a link is minted as `now() + <seconds>` with at most MAX_TTL's
-- seconds, so a replica of an earlier release still writes rows that pass this CHECK.
-- The new CHECK is NOT VALID, so adding it reads no rows; existing rows are capped and
-- the constraint validated by owt_accounts::migrations::complete, as 0003's was.

SET LOCAL lock_timeout = '5s';

ALTER TABLE sign_in_links DROP CONSTRAINT sign_in_links_lifetime;
ALTER TABLE sign_in_links ADD CONSTRAINT sign_in_links_lifetime
    CHECK (expires_at <= created_at + interval '720 hours') NOT VALID;

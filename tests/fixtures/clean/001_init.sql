-- Baysöz Labs <baysozlabs@proton.me> — clean baseline fixture (part 1/2)
CREATE ROLE authenticated NOBYPASSRLS;
CREATE ROLE service_owner NOBYPASSRLS;

CREATE TABLE public.documents (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    title text NOT NULL
);

ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.documents FORCE ROW LEVEL SECURITY;
ALTER TABLE public.documents OWNER TO service_owner;

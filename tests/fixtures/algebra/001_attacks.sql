-- Baysöz Labs <baysozlabs@proton.me> — algebra and secondary-bypass adversarial fixture
CREATE ROLE authenticated NOBYPASSRLS;

CREATE TABLE public.secrets (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    body text
);
CREATE TABLE public.exports (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    payload text
);

ALTER TABLE public.secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.exports ENABLE ROW LEVEL SECURITY;

GRANT SELECT, UPDATE ON public.secrets TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.exports TO authenticated;

CREATE POLICY wide ON public.secrets FOR SELECT TO authenticated
    USING (tenant_id = auth.uid() OR true);
CREATE POLICY weak_restrictive ON public.secrets AS RESTRICTIVE FOR SELECT TO authenticated
    USING (tenant_id = auth.uid() OR tenant_id IS NOT NULL);

CREATE POLICY header_trust ON public.exports FOR ALL TO authenticated
    USING (org_id = current_setting('request.header.x-tenant-id', true))
    WITH CHECK (org_id = current_setting('request.header.x-tenant-id', true));

CREATE FUNCTION public.export_all() RETURNS void
    LANGUAGE sql SECURITY DEFINER
    AS $$ SELECT * FROM public.exports $$;

CREATE VIEW public.secrets_view AS SELECT id, tenant_id FROM public.secrets;

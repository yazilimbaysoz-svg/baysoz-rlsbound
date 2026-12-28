-- Baysöz Labs <baysozlabs@proton.me> — adversarial vulnerable fixture
CREATE ROLE authenticated NOBYPASSRLS;
CREATE ROLE admin BYPASSRLS;

CREATE TABLE public.invoices (
    id uuid PRIMARY KEY,
    tenant_id uuid,
    amount integer NOT NULL
);

CREATE TABLE public.audit_log (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    event text
);

GRANT SELECT, INSERT, UPDATE ON public.invoices TO authenticated, admin;
GRANT ALL ON public.audit_log TO PUBLIC;

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY leak_all ON public.invoices
    AS PERMISSIVE FOR SELECT TO authenticated
    USING (true);

CREATE POLICY nullable_check ON public.invoices
    AS PERMISSIVE FOR INSERT TO authenticated
    WITH CHECK (tenant_id IS NULL OR tenant_id = auth.uid());

CREATE FUNCTION public.admin_report() RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    AS $$ BEGIN SELECT * FROM public.invoices; END $$;

CREATE VIEW public.all_invoices AS
    SELECT id, tenant_id, amount FROM public.invoices;

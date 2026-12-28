-- Baysöz Labs <baysozlabs@proton.me> — clean baseline fixture (part 2/2)
GRANT SELECT, INSERT, UPDATE, DELETE ON public.documents TO authenticated;

CREATE POLICY tenant_isolation ON public.documents
    AS PERMISSIVE FOR ALL TO authenticated
    USING (tenant_id = auth.uid())
    WITH CHECK (tenant_id = auth.uid());

CREATE FUNCTION public.current_tenant() RETURNS uuid
    LANGUAGE sql STABLE
    SET search_path = pg_catalog
    AS $$ SELECT auth.uid() $$;

CREATE VIEW public.my_documents WITH (security_invoker = true) AS
    SELECT id, tenant_id, title FROM public.documents;

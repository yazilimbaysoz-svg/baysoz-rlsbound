-- Baysöz Labs <baysozlabs@proton.me> — cross-file RLS enablement fixture (part 2/2)
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes FORCE ROW LEVEL SECURITY;

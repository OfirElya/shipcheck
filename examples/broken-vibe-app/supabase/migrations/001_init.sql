CREATE TABLE public.subscriptions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  plan text NOT NULL DEFAULT 'free',
  stripe_customer_id text
);

CREATE POLICY "allow_all_writes"
  ON public.subscriptions
  FOR ALL
  USING (true);

CREATE TABLE public.profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  email text NOT NULL
);

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

CREATE POLICY "any_authenticated_user_reads_all_profiles"
  ON public.profiles
  FOR SELECT
  USING (auth.uid() IS NOT NULL);

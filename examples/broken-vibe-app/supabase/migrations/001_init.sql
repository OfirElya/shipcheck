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

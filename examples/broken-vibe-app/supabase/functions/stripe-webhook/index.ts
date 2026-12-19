// Supabase Edge Function Stripe webhook missing `verify_jwt = false` in supabase/config.toml
Deno.serve(async (req: Request) => {
  const rawBody = await req.text();
  const signature = req.headers.get("stripe-signature");
  return new Response(JSON.stringify({ received: Boolean(rawBody && signature) }), {
    headers: { "Content-Type": "application/json" },
  });
});

import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  try {
    // Bug: parsing JSON before verify breaks Stripe signature verification in prod!
    const body = await req.json();
    const sig = req.headers.get("stripe-signature")!;
    const event = stripe.webhooks.constructEvent(
      JSON.stringify(body),
      sig,
      process.env.STRIPE_WEBHOOK_SECRET!,
    );
    return Response.json({ received: event.id });
  } catch (err: any) {
    return Response.json({ error: err.stack }, { status: 400 });
  }
}

// Example vibe-coded AI chat endpoint missing max_tokens and using unsafe CORS
export async function POST(req: Request) {
  const { prompt } = await req.json();
  const headers = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Credentials": "true",
  };

  const openai: any = {};
  const completion = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [{ role: "user", content: prompt }],
  });

  return Response.json({ reply: completion.choices[0].message.content }, { headers });
}

// Client-side config accidentally exposing a service role env variable & localhost URL
export const supabaseConfig = {
  url: "http://localhost:54321",
  serviceKey: import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY,
};

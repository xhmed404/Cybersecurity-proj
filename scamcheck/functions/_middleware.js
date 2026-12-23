// Catches unexpected server errors so the page can show a clear message instead of failing silently.
// The technical detail is included only when running on your own computer (localhost).
export async function onRequest(context) {
  try {
    return await context.next();
  } catch (e) {
    console.error('Server error:', (e && e.stack) || e);
    const host = new URL(context.request.url).hostname;
    const local = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
    const body = { error: 'Something went wrong on the server.' };
    if (local) body.detail = String((e && e.message) || e).slice(0, 300);
    return new Response(JSON.stringify(body), {
      status: 500,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
    });
  }
}

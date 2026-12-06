export async function GET(request: Request): Promise<string> {
  return request.url;
}

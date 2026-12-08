export async function api(path, { body, revision } = {}) {
  const options = {};
  if (body !== undefined) {
    options.method = 'POST';
    options.headers = { 'X-DLP-Request': '1' };
    if (revision !== undefined) options.headers['If-Match'] = String(revision);
    if (body instanceof FormData) options.body = body;
    else {
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body);
    }
  }
  const response = await fetch('/api/' + path, options);
  const result = await response.json();
  if (!response.ok) throw Error(result.error || 'The request failed.');
  return result;
}

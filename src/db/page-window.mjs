// A purge may remove the last page while someone is reading. Use the nearest remaining page.
export function pageWindow({ page, limit }, total, snapshot) {
  const pages = Math.max(1, Math.ceil(total / limit));
  return { page: Math.min(page, pages), limit, total, pages, snapshot };
}

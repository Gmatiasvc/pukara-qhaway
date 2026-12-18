export async function fetchInvoices(accountId) {
  return fetch(`/api/bff/accounts/${encodeURIComponent(accountId)}/invoices`, {
    credentials: "include",
  });
}

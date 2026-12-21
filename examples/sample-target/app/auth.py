def get_invoice(invoices: dict, invoice_id: str, current_user_id: str):
    # Intentional demo vulnerability (CWE-639 IDOR): missing owner_id check
    return invoices.get(invoice_id)

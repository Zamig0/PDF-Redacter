import sys
import re
import fitz  
import regex
import math
import subprocess
import os
import tempfile
import shutil
from main2 import detect_and_mask_signatures


MASK_CHAR = "*"
MIN_MATCH_LEN_TO_MASK = 2


PATTERNS = {
    "PHONE": regex.compile(r"""(?x)
        (?:\+?\d{1,3}[\s\-\.\(\)]*)?           
        (?:\(?\d{2,4}\)?[\s\-\.\)]*)?           
        (?:\d[\s\-\.\)]*){6,14}                 
    """),
    "EMAIL": re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"),

    "TURKISH_TCKN_WITH_PREFIX": re.compile(r"(?i)\b(?:tc|tckn|tcno)[:\s]*([1-9]\d{10})\b"),
    "PASSPORT_GENERIC": re.compile(r"(?i)\b(?:passport[:\s]*)?([A-Z0-9]{6,9})\b"),
    "CREDIT_CARD_RAW": re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
    "EXPIRY": re.compile(r"\b(?:EXP(?:iry)?[:\s]*)?(0[1-9]|1[0-2])\s*[/\-]\s*(\d{2}(?:\d{2})?)\b", re.IGNORECASE),
    "CVV_LABELED": re.compile(r"(?i)\b(?:cvv|cvc|security code|sec code)[:\s]*([0-9]{3,4})\b"),
    "THREE_FOUR_DIGITS": re.compile(r"\b[0-9]{3,4}\b"),
    "ID_NUMBER_LABELED": regex.compile(r"(?i)\b(?:ssn|tckn|tcno|id(?:\s|\.?no)|passport(?:\s|\.?no)|national\s*id)[:\s\-]*([0-9A-Z\-]{4,20})\b"),
    "ADDRESS": regex.compile(
    r"(?ix)"  
    r"(?:"
    r"\b(?:Adres|Address|Add\.?|Numéro de sécurité sociale|BSB|Iqama No|RFC|CUIT)\b\s*[:\-–]?\s*" 
    r"([A-Za-z0-9ÇçĞğİıÖöŞşÜüƏə,.\-/'\\ ]{3,}(?:\n[A-Za-z0-9ÇçĞğİıÖöŞşÜüƏə,.\-/'\\ ]{3,})?)"
    r"|"
    r"\b[A-Z0-9]{3,8}\s*(?:[A-ZÇĞİÖŞÜƏ][a-zçğıöşüə]+(?:\s+[A-ZÇĞİÖŞÜƏ][a-zçğıöşüə]+)*)\b"  
    r")"
    ),

    "PAYMENT_INFO": regex.compile(
        r"(?i)\b(?:Card\s*Number|Credit\s*Card|Payment\s*Method|IBAN|Account\s*No|Hesap\s*No|Kart\s*No|Bank|Sort\s*Code|SWIFT)\b[\s:]*([A-Za-z0-9ÇçĞğİıÖöŞşÜü,.\-/'\\ ]{2,}(\n[A-Za-z0-9ÇçĞğİıÖöŞşÜü,.\-/'\\ ]{2,}){0,2})?"
    ),
    "ADDRESS_GENERIC": re.compile(
    r"(?im)^(?:[A-Z][A-Za-z\s.'\-]+,\s*)?\d{1,5}\s+[A-Za-z0-9\s.'\-]+(?:Suite|Ste\.?|Apt|Floor|Fl\.|Unit|#)?\s*\d*\s*$"
    ),

    "IBAN": regex.compile(r"\b([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){4,30})\b", regex.IGNORECASE),
    



}


def make_mask(text, mask_char="*"):
    n = max(4, len(text))
    return mask_char * n

def luhn_check(number_str):
    """Return True if number_str (digits only) passes Luhn algorithm."""
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d = d * 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


NON_SENSITIVE_CONTEXT_WORDS = {
    "school", "student", "studentno", "student id", "class", "grade", "year", "gpa", "faculty",
    "department", "roll", "roll no", "university", "highschool", "schoolno", "school no",
    "matricula", "öğrenci", "sınıf", "not", "puan"
}

SENSITIVE_CONTEXT_WORDS = {
    "card", "credit", "cvv", "cvc", "visa", "mastercard", "amex", "passport", "tckn", "tcno",
    "ssn", "social", "security", "id no", "idnumber", "phone", "tel", "telefon"
}

def context_tokens_around(line_text, start, end, window=30):
    """Return lowercased substring around match for context checking."""
    lo = max(0, start - window)
    hi = min(len(line_text), end + window)
    return line_text[lo:hi].lower()

def looks_like_sensitive_number(label, matched, line_text, match_span):
    text = matched.strip()
    ctx = context_tokens_around(line_text, match_span[0], match_span[1])

    for w in NON_SENSITIVE_CONTEXT_WORDS:
        if w in ctx:
            return False

    if label in ("ID_NUMBER_LABELED", "CVV_LABELED", "TURKISH_TCKN_WITH_PREFIX"):
        return True

    if label == "EMAIL":
        return True

    if label == "PHONE":
        digits = len([c for c in text if c.isdigit()])
        return digits >= 7

    if label == "CREDIT_CARD_RAW":
        digits_only = "".join(ch for ch in text if ch.isdigit())
        if luhn_check(digits_only):
            return True
        for w in ("card", "visa", "mastercard", "amex", "discover", "credit"):
            if w in ctx:
                return True
        return False

    if label == "IBAN":
        if re.match(r"(?i)^[A-Z]{2}\d{2}", text):
            return True
        return False

    if label == "EXPIRY":
        if re.search(r"(?i)\b(exp|valid|thru|expiry|valid thru)\b", ctx):
            return True
        return False

    if label == "PASSPORT_GENERIC":
        if re.search(r"(?i)\bpassport\b", ctx):
            return True
        return False

    return False

def rect_for_match_in_span(span, match_start, match_end):
    x0, y0, x1, y1 = span["bbox"]
    span_text = span.get("text", "")
    span_len = len(span_text) if span_text else 1
    rel_start = match_start / span_len
    rel_end = match_end / span_len
    r_x0 = x0 + rel_start * (x1 - x0)
    r_x1 = x0 + rel_end * (x1 - x0)
    pad_x = max(1.0, 0.02 * (x1 - x0))
    pad_y = max(1.0, 0.1 * (y1 - y0))
    return fitz.Rect(r_x0 - pad_x, y0 - pad_y, r_x1 + pad_x, y1 + pad_y)



def rect_for_range_across_line(line_spans, start_idx, end_idx):
    acc = 0
    start_span_i = None
    end_span_i = None
    start_offset = None
    end_offset = None
    for i, sp in enumerate(line_spans):
        l = len(sp.get("text",""))
        if start_span_i is None and acc + l > start_idx:
            start_span_i = i
            start_offset = start_idx - acc
        if end_span_i is None and acc + l >= end_idx:
            end_span_i = i
            end_offset = end_idx - acc
            break
        acc += l
    if start_span_i is None:
        start_span_i = 0
        start_offset = 0
    if end_span_i is None:
        end_span_i = len(line_spans) - 1
        end_offset = len(line_spans[-1].get("text",""))
    s_sp = line_spans[start_span_i]
    e_sp = line_spans[end_span_i]
    sx0, sy0, sx1, sy1 = s_sp["bbox"]
    ex0, ey0, ex1, ey1 = e_sp["bbox"]
    s_len = max(1, len(s_sp.get("text","")))
    e_len = max(1, len(e_sp.get("text","")))
    left_x = sx0 + (start_offset / s_len) * (sx1 - sx0)
    right_x = ex0 + (end_offset / e_len) * (ex1 - ex0)
    top_y = min(sy0, ey0)
    bottom_y = max(sy1, ey1)
    pad_x = max(2.0, 0.05 * (right_x - left_x)) 
    pad_y = max(1.5, 0.15 * (bottom_y - top_y)) 
    return fitz.Rect(left_x - pad_x, top_y - pad_y, right_x + pad_x, bottom_y + pad_y)


def mask_pdf(input_path, output_path, patterns=PATTERNS, verbose=True):
    doc = fitz.open(input_path)
    total_masked = 0
    for page_index in range(len(doc)):
        page = doc[page_index]
        pagedict = page.get_text("dict")
        redacts = []
        for block in pagedict.get("blocks", []):
            if block.get("type", 0) != 0:
                continue
            for line in block.get("lines", []):
                line_spans = line.get("spans", [])
                line_text = "".join(sp.get("text", "") for sp in line_spans)
                if not line_text.strip():
                    continue

                for si, span in enumerate(line_spans):
                    span_text = span.get("text", "")
                    if not span_text.strip():
                        continue
                    for label, pat in patterns.items():
                        if label == "CREDIT_CARD_RAW":
                            continue
                        for m in pat.finditer(span_text):
                            matched = m.group(0)
                            global_start = sum(len(s.get("text","")) for s in line_spans[:si]) + m.start()
                            global_end = global_start + len(matched)
                            if len(matched.strip()) < MIN_MATCH_LEN_TO_MASK:
                                continue
                            if looks_like_sensitive_number(label, matched, line_text, (global_start, global_end)):
                                rect = rect_for_match_in_span(span, m.start(), m.end())
                                redacts.append((rect, make_mask(matched, MASK_CHAR), span.get("size", 0)))
                                total_masked += 1
                                if verbose:
                                    print(f"[Page {page_index+1}] Span match [{label}] '{matched}' -> {rect}")

                for card_m in patterns["CREDIT_CARD_RAW"].finditer(line_text):
                    card_text = card_m.group(0)
                    start_idx, end_idx = card_m.start(), card_m.end()
                    if looks_like_sensitive_number("CREDIT_CARD_RAW", card_text, line_text, (start_idx, end_idx)):
                        rc_rect = rect_for_range_across_line(line_spans, start_idx, end_idx)
                        redacts.append((rc_rect, make_mask(card_text, MASK_CHAR), line_spans[0].get("size", 0)))
                        total_masked += 1
                        if verbose:
                            print(f"[Page {page_index+1}] Card in line -> '{card_text}' rect={rc_rect}")

                        for exp_m in patterns["EXPIRY"].finditer(line_text):
                            exp_text = exp_m.group(0)
                            exp_start, exp_end = exp_m.start(), exp_m.end()
                            ctx = context_tokens_around(line_text, exp_start, exp_end)
                            if re.search(r"(?i)\b(exp|valid|thru|expiry)\b", ctx) or (exp_start >= end_idx - 10 and exp_start <= end_idx + 40):
                                r_exp = rect_for_range_across_line(line_spans, exp_start, exp_end)
                                redacts.append((r_exp, make_mask(exp_text, MASK_CHAR), line_spans[0].get("size", 0)))
                                if verbose:
                                    print(f"[Page {page_index+1}] Expiry near card -> '{exp_text}' rect={r_exp}")

                        for cvv_m in patterns["CVV_LABELED"].finditer(line_text):
                            cvv_text = cvv_m.group(0)
                            cvv_start, cvv_end = cvv_m.start(), cvv_m.end()
                            r_cvv = rect_for_range_across_line(line_spans, cvv_start, cvv_end)
                            redacts.append((r_cvv, make_mask(cvv_text, MASK_CHAR), line_spans[0].get("size", 0)))
                            if verbose:
                                print(f"[Page {page_index+1}] CVV labeled -> '{cvv_text}' rect={r_cvv}")

                        after_segment = line_text[end_idx:end_idx+10]
                        for f_m in patterns["THREE_FOUR_DIGITS"].finditer(after_segment):
                            f_start = end_idx + f_m.start()
                            f_end = end_idx + f_m.end()
                            ctx = context_tokens_around(line_text, f_start, f_end)
                            between = line_text[end_idx:f_start]
                            if re.fullmatch(r"[\s\-\.\:]{0,3}", between) and not any(w in ctx for w in NON_SENSITIVE_CONTEXT_WORDS):
                                r_f = rect_for_range_across_line(line_spans, f_start, f_end)
                                redacts.append((r_f, make_mask(f_m.group(0), MASK_CHAR), line_spans[0].get("size", 0)))
                                if verbose:
                                    print(f"[Page {page_index+1}] Fallback 3-4d after card -> '{f_m.group(0)}' rect={r_f}")

                for id_m in patterns["ID_NUMBER_LABELED"].finditer(line_text):
                    id_text = id_m.group(0)
                    start_idx, end_idx = id_m.start(), id_m.end()
                    if looks_like_sensitive_number("ID_NUMBER_LABELED", id_text, line_text, (start_idx, end_idx)):
                        r_id = rect_for_range_across_line(line_spans, start_idx, end_idx)
                        redacts.append((r_id, make_mask(id_text, MASK_CHAR), line_spans[0].get("size", 0)))
                        if verbose:
                            print(f"[Page {page_index+1}] Labeled ID -> '{id_text}' rect={r_id}")

                for addr_m in patterns["ADDRESS"].finditer(line_text):
                    addr_text = addr_m.group(1)
                    if not addr_text:
                        continue
                    r_addr = rect_for_range_across_line(line_spans, addr_m.start(1), addr_m.end(1))
                    redacts.append((r_addr, make_mask(addr_text, MASK_CHAR), line_spans[0].get("size", 0)))
                    if verbose:
                        print(f"[Page {page_index+1}] Address content masked -> '{addr_text}' rect={r_addr}")

                for addr_m in patterns["ADDRESS_GENERIC"].finditer(line_text):
                    addr_text = addr_m.group(0)
                    r_addr = rect_for_range_across_line(line_spans, addr_m.start(), addr_m.end())
                    redacts.append((r_addr, make_mask(addr_text, MASK_CHAR), line_spans[0].get("size", 0)))
                    if verbose:
                        print(f"[Page {page_index+1}] Generic address masked -> '{addr_text}' rect={r_addr}")


                for pay_m in patterns["PAYMENT_INFO"].finditer(line_text):
                    pay_content = pay_m.group(1)
                    if not pay_content:
                        continue
                    r_pay = rect_for_range_across_line(line_spans, pay_m.start(1), pay_m.end(1))
                    redacts.append((r_pay, make_mask(pay_content, MASK_CHAR), line_spans[0].get("size", 0)))
                    if verbose:
                        print(f"[Page {page_index+1}] Payment info masked -> '{pay_content}' rect={r_pay}")

                for iban_m in patterns.get("IBAN", []).finditer(line_text):
                    iban_text = iban_m.group(1)
                    start_idx, end_idx = iban_m.start(1), iban_m.end(1)
                    if looks_like_sensitive_number("IBAN", iban_text, line_text, (start_idx, end_idx)):
                        r_iban = rect_for_range_across_line(line_spans, start_idx, end_idx)
                        redacts.append((r_iban, make_mask(iban_text, MASK_CHAR), line_spans[0].get("size", 0)))
                        total_masked += 1
                        if verbose:
                            print(f"[Page {page_index+1}] IBAN masked -> '{iban_text}' rect={r_iban}")


                lines_merged = []
                for ln in block.get("lines", []):
                    spans = sorted(ln.get("spans", []), key=lambda s: s["bbox"][0])
                    text = "".join(s["text"] for s in spans).strip()
                    if text:
                        avg_y = sum(s["bbox"][1] for s in spans) / len(spans)
                        lines_merged.append((avg_y, spans, text))

                lines_merged = []
                for ln in block.get("lines", []):
                    spans = sorted(ln.get("spans", []), key=lambda s: s["bbox"][0])
                    text = "".join(s["text"] for s in spans).strip()
                    if text:
                        avg_y = sum(s["bbox"][1] for s in spans) / len(spans)
                        lines_merged.append((avg_y, spans, text))

                lines_merged.sort(key=lambda t: t[0])

                def looks_like_address_line(t: str) -> bool:
                    t_norm = t.strip().lower()

                    if len(t_norm) < 8:
                        return False

                    if not (re.search(r"\d", t_norm) and re.search(r"[a-z]", t_norm)):
                        return False

                    if not re.search(r"(,|#|no\.?|suite|apt|flat|bldg|block|unit|st|street|road|avenue|rd|mah|sok)", t_norm):
                        return False
                    if re.search(r"\b(account|statement|invoice|balance|page|section|total|amount|personal|summary)\b", t_norm):
                        return False

                    if re.search(r"\d+\s+[a-z].*(street|road|ave|rd|mah|sok|no\.?|apt|suite|blok)", t_norm):
                        return True

                    return False


                def looks_like_city_or_postal_line(t: str) -> bool:
                    t_norm = t.strip().lower()
                    if re.search(r"\b(city|province|state|country|shire|county|istanbul|ankara|izmir|baku|london|new york|paris|toronto|berlin)\b", t_norm):
                        return True
                    if re.search(r"\b[A-Z]{1,3}\d{1,4}[A-Z]{1,3}\b", t, re.I):
                        return True
                    if len(t_norm.split()) == 1 and re.match(r"^[A-Za-z]{3,}$", t_norm):
                        return True
                    return False



                i = 0
                while i < len(lines_merged):
                    group = [lines_merged[i]]
                    for j in range(i + 1, min(i + 6, len(lines_merged))):
                        if abs(lines_merged[j][0] - lines_merged[j - 1][0]) < 18:
                            group.append(lines_merged[j])
                        else:
                            break

                    addr_like = sum(looks_like_address_line(t[2]) for t in group)
                    city_like = sum(looks_like_city_or_postal_line(t[2]) for t in group)
                    if addr_like >= 1 and (city_like >= 1 or len(group) >= 3):
                        spans_all = [s for _, spans, _ in group for s in spans]
                        xs0 = min(s["bbox"][0] for s in spans_all)
                        ys0 = min(s["bbox"][1] for s in spans_all)
                        xs1 = max(s["bbox"][2] for s in spans_all)
                        ys1 = max(s["bbox"][3] for s in spans_all)
                        rect = fitz.Rect(xs0 - 8, ys0 - 4, xs1 + 8, ys1 + 4)
                        full_text = " ".join(t[2] for t in group)
                        redacts.append((rect, make_mask(full_text, MASK_CHAR), 10))
                        if verbose:
                            print(f"[Page {page_index+1}] Multi-line address (heuristic) masked -> {full_text}")
                        i += len(group)
                    else:
                        i += 1
                        



        unique = []
        seen = set()
        for rect, mask_text, fsize in redacts:
            key = (round(rect.x0,1), round(rect.y0,1), round(rect.x1,1), round(rect.y1,1), mask_text)
            if key not in seen:
                seen.add(key)
                unique.append((rect, mask_text, fsize))

        for rect, mask_text, fsize in unique:
            try:
                page.add_redact_annot(rect, fill=(1,1,1))
            except Exception:
                pass
        if unique:
            page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_NONE)
            for rect, mask_text, fsize in unique:
                fontsize = fsize if fsize and fsize > 2 else max(8, rect.height * 0.6)
                try:
                    page.insert_textbox(rect, mask_text, fontsize=fontsize, fontname="helv", align=1, color=(0,0,0))
                except Exception:
                    try:
                        page.insert_textbox(rect, mask_text, fontsize=max(6, fontsize/1.4), fontname="helv", align=1, color=(0,0,0))
                    except Exception:
                        if verbose:
                            print(f"Warning: could not write mask for rect {rect}")

    doc.save(output_path, deflate=True)
    doc.close()
    if verbose:
        print(f"Processing complete. Masked items: approximate {total_masked}. Saved to {output_path}")

    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
        temp_copy = tmp.name

    shutil.copy(output_path, temp_copy)

    detect_and_mask_signatures(temp_copy, output_path, debug=True)

    os.remove(temp_copy)

    print(f"Signature checked: {output_path}")
    try:
        import pikepdf

        pdf = pikepdf.open(output_path, allow_overwriting_input=True)

        pdf.metadata = {}

        if "/Metadata" in pdf.Root:
            del pdf.Root["/Metadata"]

        pdf.save(output_path)
        pdf.close()

        print(f"Metadata cleaned and saved: {output_path}")

    except Exception as e:
        print(f"Metadata cleaning failed: {e}")



def main():
    if len(sys.argv) < 3:
        print("Usage: python pdf_mask_pii_improved.py input.pdf output_masked.pdf")
        sys.exit(1)
    mask_pdf(sys.argv[1], sys.argv[2])

if __name__ == "__main__":
    main()

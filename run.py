import os
from main import mask_pdf

def main():
    input_pdf = "input_pdf.pdf"

    if not input_pdf.lower().endswith(".pdf"):
        input_pdf += ".pdf"

    if not os.path.exists(input_pdf):
        search_paths = [
            "/usr/src/app/widget",
            "/usr/src/app/product_run",  
            "/usr/src/app",
            "/workspace",
            "/app",
            "/mnt/data",
            "/tmp",
            "/",
        ]
        found_path = None
        for base in search_paths:
            candidate = os.path.join(base, input_pdf)
            if os.path.exists(candidate):
                found_path = candidate
                break
            if "product_run" in input_pdf:
                alt_candidate = os.path.join(base, os.path.basename(input_pdf))
                if os.path.exists(alt_candidate):
                    found_path = alt_candidate
                    break

        if not found_path:
            raise FileNotFoundError(f"❌ PDF not found anywhere in known paths: {input_pdf}")
        input_pdf = found_path

    print(f"✅ Found input PDF: {input_pdf}")

    output_dir = "output"
    os.makedirs(output_dir, exist_ok=True)
    output_pdf = os.path.join(output_dir, "masked_" + os.path.basename(input_pdf))

    print(f"🔄 Processing: {input_pdf}")
    mask_pdf(input_pdf, output_pdf, verbose=True)
    print(f"✅ Done! Output saved to {output_pdf}")

if __name__ == "__main__":
    main()

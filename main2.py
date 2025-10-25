
import sys
import fitz   
import cv2
import numpy as np


DPI_ZOOM = 3.0            
MIN_WIDTH_PX = 80         
MAX_WIDTH_RATIO = 0.9     
MIN_HEIGHT_PX = 15        
MAX_HEIGHT_RATIO = 0.25   
MIN_AREA_PIX = 200       
MAX_AREA_RATIO = 0.2      
MAX_SOLIDITY = 0.85       
MIN_DENSITY = 0.002       
MAX_DENSITY = 0.6        
MORPH_KERNEL = (3,3)      
DEBUG_SAVE_IMAGES = False 


def rasterize_page_to_image(page, zoom=DPI_ZOOM):
    mat = fitz.Matrix(zoom, zoom)
    pix = page.get_pixmap(matrix=mat, alpha=False)
    mode = pix.n  
    arr = np.frombuffer(pix.samples, dtype=np.uint8)
    if mode == 1:
        img = arr.reshape(pix.height, pix.width)
    else:
        img = arr.reshape(pix.height, pix.width, mode)
        
        if mode == 3:
            img = cv2.cvtColor(img, cv2.COLOR_RGB2BGR)
    return img, pix.width, pix.height, pix

def find_signature_candidates(img):

    if img.ndim == 3:
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    else:
        gray = img.copy()

    
    blur = cv2.GaussianBlur(gray, (5,5), 0)
    th = cv2.adaptiveThreshold(blur, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
                               cv2.THRESH_BINARY_INV, 51, 9)

    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, MORPH_KERNEL)
    opened = cv2.morphologyEx(th, cv2.MORPH_OPEN, kernel)

    contours, _ = cv2.findContours(opened, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

    h_img, w_img = gray.shape[:2]
    page_area = h_img * w_img
    candidates = []

    for cnt in contours:
        area = cv2.contourArea(cnt)
        if area < MIN_AREA_PIX:
            continue
        x,y,w,h = cv2.boundingRect(cnt)

        if w < MIN_WIDTH_PX or h < MIN_HEIGHT_PX:
            continue
        if w > MAX_WIDTH_RATIO * w_img:
            continue
        if h > MAX_HEIGHT_RATIO * h_img:
            continue
        if area > MAX_AREA_RATIO * page_area:
            continue

        hull = cv2.convexHull(cnt)
        hull_area = cv2.contourArea(hull) if len(hull) >= 3 else area
        solidity = float(area) / (hull_area + 1e-9)

        if solidity > MAX_SOLIDITY:
            continue

        roi = opened[y:y+h, x:x+w]
        ink_pixels = int(np.count_nonzero(roi))
        bbox_area = w * h
        density = ink_pixels / (bbox_area + 1e-9)

        if density < MIN_DENSITY or density > MAX_DENSITY:
            continue

        aspect = w / (h + 1e-9)

        score = {
            "area": area,
            "solidity": solidity,
            "density": density,
            "aspect": aspect,
            "bbox_px": (x,y,w,h)
        }

        if aspect < 1.2 and solidity > 0.6:
            continue

        candidates.append((x,y,w,h,score))

    return candidates, opened

def pixel_bbox_to_pdf_rect(page, bbox_px, img_w, img_h, pix):
    x,y,w,h = bbox_px
    page_rect = page.rect  
    scale_x = page_rect.width / img_w
    scale_y = page_rect.height / img_h

    x0 = x * scale_x
    y0 = y * scale_y
    x1 = (x + w) * scale_x
    y1 = (y + h) * scale_y

    pad_x = max(2.0, 0.01 * page_rect.width)
    pad_y = max(1.5, 0.01 * page_rect.height)
    return fitz.Rect(x0 - pad_x, y0 - pad_y, x1 + pad_x, y1 + pad_y)

def detect_and_mask_signatures(input_pdf, output_pdf, debug=False):
    doc = fitz.open(input_pdf)
    total = 0
    for pno in range(len(doc)):
        page = doc[pno]
        img, img_w, img_h, pix = rasterize_page_to_image(page, zoom=DPI_ZOOM)
        candidates, mask_img = find_signature_candidates(img)

        if debug and DEBUG_SAVE_IMAGES:
            cv2.imwrite(f"page_{pno+1}_raster.png", img)
            cv2.imwrite(f"page_{pno+1}_mask.png", mask_img)

        redacts = []
        for (x,y,w,h,score) in candidates:
            rect = pixel_bbox_to_pdf_rect(page, (x,y,w,h), img_w, img_h, pix)
            redacts.append(rect)
            total += 1
            if debug:
                print(f"[Page {pno+1}] Candidate bbox px={x,y,w,h} -> pdf_rect={rect} score={score}")

        if redacts:
            merged = []
            used = [False]*len(redacts)
            for i, r in enumerate(redacts):
                if used[i]:
                    continue
                cur = r
                for j, s in enumerate(redacts):
                    if i==j or used[j]:
                        continue
                    if cur.intersects(s) or abs(cur.x0 - s.x1) < 1 or abs(cur.x1 - s.x0) < 1 or abs(cur.y0 - s.y1) < 1 or abs(cur.y1 - s.y0) < 1:
                        cur = cur | s  
                        used[j] = True
                merged.append(cur)
            for r in merged:
                try:
                    page.add_redact_annot(r, fill=(1,1,1))
                except Exception as e:
                    if debug:
                        print("add_redact_annot failed:", e)
            if merged:
                page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_NONE)
                for r in merged:
                    try:
                        page.insert_textbox(r, "SIGNATURE REMOVED", fontsize=max(7, r.height*0.2),
                                            fontname="helv", align=1, color=(0,0,0))
                    except Exception:
                        pass

    doc.save(output_pdf, deflate=True)
    doc.close()
    print(f"Done. Approximate masked regions: {total}. Saved to {output_pdf}")

def main():
    if len(sys.argv) < 3:
        print("Usage: python detect_and_mask_signatures.py input.pdf output_masked.pdf")
        sys.exit(1)
    inp = sys.argv[1]
    out = sys.argv[2]
    detect_and_mask_signatures(inp, out, debug=True)

if __name__ == "__main__":
    main()

This Python script provides an automated solution for detecting and masking sensitive personal information (PII) in PDF documents. It leverages various regular expression patterns to identify PII data, such as credit card numbers, phone numbers, email addresses, national IDs, and more. The script applies redactions to these detected elements to protect privacy and prevent unauthorized access to sensitive information.

Features:

-__Automatic PII Detection__: Detects important information such as names, national IDs (T.C. No / SSN), passport & ID numbers, IBAN/credit card numbers, phone numbers, emails, addresses and more.

-__Visual Redaction__: Automatically masks signatures in pdf.

-__PDF Metadata & EXIF Cleaning__: Removes metadata fields like Author, CreationDate, EXIF/GPS, and other hidden identifiers that could reveal document origins.

-__Audit & Logging__: Keeps a secure record of which fields were masked, by whom, and when — without storing any PII data in logs.

-__Offline Working__: FTRedact can works entirely offline on Windows, macOS, and Linux — ensuring full privacy and no internet dependency.

__Installation:__

1. __Clone the repository or download the script.__

2. __Install the required dependencies:__ (requirements.txt)

3. __Run the script:__ `python main.py input.pdf output_masked.pdf`.
 

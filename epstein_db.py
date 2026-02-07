#!/usr/bin/env python3
"""
Epstein Network Searchable Database
====================================
Builds a unified SQLite database from all JSON and CSV data sources,
then provides powerful search/analysis capabilities focused on the most
incriminating and significant findings.

Usage:
    python epstein_db.py build          # Build the SQLite database from all sources
    python epstein_db.py search <term>  # Free-text search across all tables
    python epstein_db.py damning        # Run all pre-built damning analysis queries
    python epstein_db.py connections <name>  # Show all connections for a person
    python epstein_db.py docs <name>    # Show all documents mentioning a person
    python epstein_db.py emails [term]  # Search/list emails (optional filter)
    python epstein_db.py victims [term] # Search potential victims data
    python epstein_db.py timeline <name> # Show timeline for a person
    python epstein_db.py coappear <name1> <name2>  # Find docs where both appear
    python epstein_db.py query <sql>    # Run arbitrary SQL against the database
    python epstein_db.py report         # Generate full damning findings report
"""

import sqlite3
import json
import csv
import sys
import os
import textwrap
from pathlib import Path
from collections import defaultdict

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "epstein_network.db")
DATA_DIR = os.path.dirname(os.path.abspath(__file__))


# =============================================================================
# DATABASE BUILDER
# =============================================================================

def build_database():
    """Build SQLite database from all JSON and CSV sources."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    print("[*] Creating database schema...")
    _create_schema(c)

    print("[*] Loading focused_entities.json (main network)...")
    _load_focused_entities(c)

    print("[*] Loading dataset8_all_names.csv (23k+ names)...")
    _load_names_csv(c)

    print("[*] Loading dataset8_emails.csv (936 emails)...")
    _load_emails_csv(c)

    print("[*] Loading dataset8_potential_victims.csv...")
    _load_victims_csv(c)

    print("[*] Loading dataset8_redacted_scan.json (full scan results)...")
    _load_redacted_scan(c)

    print("[*] Loading dataset6_entities.json (Grand Jury Transcripts)...")
    _load_dataset_entities(c, "dataset6_entities.json", "dataset6")

    print("[*] Loading dataset7_entities.json (Grand Jury Testimony 2007)...")
    _load_dataset_entities(c, "dataset7_entities.json", "dataset7")

    print("[*] Building full-text search indexes...")
    _build_fts(c)

    conn.commit()

    # Print stats
    tables = ["people", "connections", "person_docs", "person_locations",
              "person_years", "emails", "names_extracted", "potential_victims",
              "phones_extracted", "grand_jury_entities", "grand_jury_contexts"]
    print("\n[+] Database built successfully: %s" % DB_PATH)
    print("    Tables:")
    for t in tables:
        c.execute(f"SELECT COUNT(*) FROM {t}")
        count = c.fetchone()[0]
        print(f"      {t}: {count:,} rows")

    conn.close()


def _create_schema(c):
    c.executescript("""
    -- Core people from focused_entities.json
    CREATE TABLE people (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE NOT NULL,
        category TEXT,
        mention_count INTEGER DEFAULT 0,
        role TEXT,
        source TEXT DEFAULT 'focused_entities'
    );

    -- Connections between people
    CREATE TABLE connections (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        person_name TEXT NOT NULL,
        connected_to TEXT NOT NULL,
        strength INTEGER DEFAULT 1,
        UNIQUE(person_name, connected_to)
    );

    -- Documents each person appears in
    CREATE TABLE person_docs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        person_name TEXT NOT NULL,
        doc_id TEXT NOT NULL
    );

    -- Location associations
    CREATE TABLE person_locations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        person_name TEXT NOT NULL,
        location TEXT NOT NULL,
        count INTEGER DEFAULT 1
    );

    -- Year/timeline data
    CREATE TABLE person_years (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        person_name TEXT NOT NULL,
        year INTEGER NOT NULL,
        count INTEGER DEFAULT 1
    );

    -- All extracted emails from dataset8
    CREATE TABLE emails (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL,
        occurrences INTEGER DEFAULT 1,
        sample_files TEXT,
        domain TEXT,
        is_personal INTEGER DEFAULT 0,
        is_government INTEGER DEFAULT 0,
        is_legal INTEGER DEFAULT 0,
        associated_person TEXT
    );

    -- All extracted names from dataset8
    CREATE TABLE names_extracted (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        category TEXT,
        mention_count INTEGER DEFAULT 0,
        sample_files TEXT
    );

    -- Potential victims
    CREATE TABLE potential_victims (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        mention_count INTEGER DEFAULT 0,
        files TEXT
    );

    -- Phone numbers from dataset8
    CREATE TABLE phones_extracted (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        phone TEXT NOT NULL,
        count INTEGER DEFAULT 1,
        files TEXT
    );

    -- Grand jury entity extractions (dataset6, dataset7)
    CREATE TABLE grand_jury_entities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source TEXT NOT NULL,
        name TEXT NOT NULL,
        count INTEGER DEFAULT 0,
        category TEXT,
        document_count INTEGER DEFAULT 0
    );

    -- Grand jury testimony context snippets
    CREATE TABLE grand_jury_contexts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source TEXT NOT NULL,
        entity_name TEXT NOT NULL,
        context TEXT NOT NULL
    );

    -- Key document flags (for damning content)
    CREATE TABLE flagged_documents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        doc_id TEXT NOT NULL,
        flag_type TEXT NOT NULL,
        description TEXT,
        people_involved TEXT,
        severity TEXT DEFAULT 'high'
    );

    CREATE INDEX idx_people_category ON people(category);
    CREATE INDEX idx_people_name ON people(name);
    CREATE INDEX idx_connections_person ON connections(person_name);
    CREATE INDEX idx_connections_target ON connections(connected_to);
    CREATE INDEX idx_person_docs_person ON person_docs(person_name);
    CREATE INDEX idx_person_docs_doc ON person_docs(doc_id);
    CREATE INDEX idx_emails_domain ON emails(domain);
    CREATE INDEX idx_emails_personal ON emails(is_personal);
    CREATE INDEX idx_names_category ON names_extracted(category);
    CREATE INDEX idx_names_count ON names_extracted(mention_count DESC);
    CREATE INDEX idx_victims_count ON potential_victims(mention_count DESC);
    CREATE INDEX idx_gj_source ON grand_jury_entities(source);
    CREATE INDEX idx_gj_name ON grand_jury_entities(name);
    CREATE INDEX idx_flagged_type ON flagged_documents(flag_type);
    CREATE INDEX idx_flagged_severity ON flagged_documents(severity);
    """)


def _load_focused_entities(c):
    path = os.path.join(DATA_DIR, "focused_entities.json")
    with open(path) as f:
        data = json.load(f)

    for name, info in data.get("people", {}).items():
        c.execute(
            "INSERT OR IGNORE INTO people (name, category, mention_count, role) VALUES (?, ?, ?, ?)",
            (name, info.get("category"), info.get("count", 0), info.get("role"))
        )

        for doc in info.get("docs", []):
            c.execute("INSERT INTO person_docs (person_name, doc_id) VALUES (?, ?)", (name, doc))

        for loc, cnt in info.get("locations", {}).items():
            c.execute("INSERT INTO person_locations (person_name, location, count) VALUES (?, ?, ?)",
                       (name, loc, cnt))

        for year, cnt in info.get("years", {}).items():
            c.execute("INSERT INTO person_years (person_name, year, count) VALUES (?, ?, ?)",
                       (name, int(year), cnt))

        for conn_name, strength in info.get("connections", {}).items():
            c.execute(
                "INSERT OR IGNORE INTO connections (person_name, connected_to, strength) VALUES (?, ?, ?)",
                (name, conn_name, strength)
            )


def _load_names_csv(c):
    path = os.path.join(DATA_DIR, "dataset8_all_names.csv")
    if not os.path.exists(path):
        print("    [!] File not found, skipping")
        return
    with open(path, newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        batch = []
        for row in reader:
            batch.append((
                row.get("Name", ""),
                row.get("Category", ""),
                int(row.get("Mention Count", 0)),
                row.get("Sample Files", "")
            ))
            if len(batch) >= 1000:
                c.executemany(
                    "INSERT INTO names_extracted (name, category, mention_count, sample_files) VALUES (?, ?, ?, ?)",
                    batch
                )
                batch = []
        if batch:
            c.executemany(
                "INSERT INTO names_extracted (name, category, mention_count, sample_files) VALUES (?, ?, ?, ?)",
                batch
            )


def _load_emails_csv(c):
    path = os.path.join(DATA_DIR, "dataset8_emails.csv")
    if not os.path.exists(path):
        print("    [!] File not found, skipping")
        return

    # Known email-to-person mappings
    email_person_map = {
        "gmax1@mindspring.com": "Ghislaine Maxwell",
        "gmaxl@mindspring.com": "Ghislaine Maxwell",
        "lmenninger@hmflaw.com": "Laura Menninger",
        "imenninger@hmflaw.com": "Laura Menninger",
        "jpagliuca@hmflaw.com": "Jeff Pagliuca",
        "ceverdell@cohengresser.com": "Christian Everdell",
        "bcsternheim@mac.com": "Bobbi Sternheim",
        "bcstemheim@mac.com": "Bobbi Sternheim",
        "aacosta@usa.doj.gov": "Alexander Acosta",
        "stanpottinger@aol.com": "Stan Pottinger",
        "bbarket@barketepstein.com": "Bruce Barket",
        "mcohen@cohengresser.com": "Mark Cohen",
        "brad@epllc.com": "Brad Edwards",
        "smccawley@bsfllp.com": "Sigrid McCawley",
        "cassellp@law.utah.edu": "Paul Cassell",
        "donnini@butzel.com": "Unknown - Legal",
        "victimservices@fbi.gov": "FBI Victim Services",
        "jganoza@terra.com.pe": "Juanesteban Ganoza",
    }

    personal_domains = {"aol.com", "yahoo.com", "gmail.com", "mindspring.com",
                        "mac.com", "me.com", "live.com", "att.net", "hotmail.com",
                        "pipex.com", "terra.com.pe"}
    gov_domains = {"usa.doj.gov", "usdoj.gov", "fbi.gov", "cbp.dhs.gov",
                   "uscourts.gov", "nysd.uscourts.gov", "ca2.uscourts.gov",
                   "bop.gov", "nypd.org"}
    legal_domains = {"hmflaw.com", "cohengresser.com", "barketepstein.com",
                     "bsfllp.com", "epllc.com", "kirkland.com", "butzel.com",
                     "crowell.com", "sondeeracine.com", "hugheshubbard.com",
                     "law.utah.edu"}

    with open(path, newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            email = row.get("Email", "")
            occurrences = int(row.get("Occurrences", 0))
            sample_files = row.get("Sample Files", "")
            domain = email.split("@")[-1].lower() if "@" in email else ""
            email_lower = email.lower()

            is_personal = 1 if domain in personal_domains else 0
            is_gov = 1 if any(domain.endswith(g) for g in gov_domains) else 0
            is_legal = 1 if domain in legal_domains else 0
            person = email_person_map.get(email_lower, "")

            c.execute(
                """INSERT INTO emails (email, occurrences, sample_files, domain,
                   is_personal, is_government, is_legal, associated_person)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (email, occurrences, sample_files, domain,
                 is_personal, is_gov, is_legal, person)
            )


def _load_victims_csv(c):
    path = os.path.join(DATA_DIR, "dataset8_potential_victims.csv")
    if not os.path.exists(path):
        print("    [!] File not found, skipping")
        return
    with open(path, newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        batch = []
        for row in reader:
            batch.append((
                row.get("Name", ""),
                int(row.get("Mention Count", 0)),
                row.get("Files", "")
            ))
            if len(batch) >= 2000:
                c.executemany(
                    "INSERT INTO potential_victims (name, mention_count, files) VALUES (?, ?, ?)",
                    batch
                )
                batch = []
        if batch:
            c.executemany(
                "INSERT INTO potential_victims (name, mention_count, files) VALUES (?, ?, ?)",
                batch
            )


def _load_redacted_scan(c):
    path = os.path.join(DATA_DIR, "dataset8_redacted_scan.json")
    if not os.path.exists(path):
        print("    [!] File not found, skipping")
        return

    with open(path) as f:
        data = json.load(f)

    # Load phones
    for phone, info in data.get("phones", {}).items():
        c.execute("INSERT INTO phones_extracted (phone, count, files) VALUES (?, ?, ?)",
                   (phone, info.get("count", 1), json.dumps(info.get("files", [])[:10])))

    # Flag critical documents
    _flag_critical_documents(c, data)


def _flag_critical_documents(c, scan_data):
    """Identify and flag the most damning documents based on content analysis."""

    # 1. Peru "girls" email chain
    c.execute(
        """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
           VALUES (?, ?, ?, ?, ?)""",
        ("EFTA00011438", "trafficking_evidence",
         "2002 email chain discussing arranging 'girls' in Peru. Quote: 'About the girls... how old is he?'. "
         "Contact Juanesteban Ganoza arranging travel/girls.",
         "Ghislaine Maxwell, Juanesteban Ganoza", "critical")
    )

    # 2. Sex Offender Registry data
    c.execute(
        """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
           VALUES (?, ?, ?, ?, ?)""",
        ("EFTA00037421", "victim_ages",
         "Epstein Sex Offender Registry - fully extractable from 'redacted' PDF. "
         "Victim ages: Female 14, Female 16, Female Unknown. "
         "Offenses: Sexual Intercourse, Deviate Sexual Intercourse, Sexual Contact (all 'More Than Once'). "
         "11 email addresses, multiple vehicles with plates, encrypted messaging apps (Signal, Telegram, WhatsApp, Confide).",
         "Jeffrey Epstein", "critical")
    )

    # 3. Maxwell personal email documents
    maxwell_email_docs = set()
    for email_key in ["gmax1@mindspring.com", "gmaxl@mindspring.com"]:
        if email_key in scan_data.get("emails", {}):
            maxwell_email_docs.update(scan_data["emails"][email_key].get("files", []))
    for doc in maxwell_email_docs:
        c.execute(
            """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
               VALUES (?, ?, ?, ?, ?)""",
            (doc, "personal_email_exposed",
             f"Contains Ghislaine Maxwell's personal email (gmax1@mindspring.com) - improperly redacted",
             "Ghislaine Maxwell", "high")
        )

    # 4. Epstein email documents
    epstein_emails = ["LITTLESTJEFF@YAHOO.COM", "JEFFREYEPSTEIN@LIVE.COM",
                      "JEFFREYEPSTEINORG@GMAIL.COM", "JEEVACATION1@ME.COM"]
    for email_key in epstein_emails:
        email_lower = email_key.lower()
        for em, info in scan_data.get("emails", {}).items():
            if em.lower() == email_lower:
                for doc in info.get("files", []):
                    c.execute(
                        """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
                           VALUES (?, ?, ?, ?, ?)""",
                        (doc, "personal_email_exposed",
                         f"Contains Epstein email ({email_key}) - improperly redacted",
                         "Jeffrey Epstein", "high")
                    )

    # 5. DOJ OPR report (plea deal analysis)
    for doc_id in ["2020.11 DOJ Office of Professional Responsibility Report Executive Summary.pdf"]:
        c.execute(
            """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
               VALUES (?, ?, ?, ?, ?)""",
            (doc_id, "plea_deal_misconduct",
             "DOJ Office of Professional Responsibility Report - examines Acosta's handling of "
             "the original 2007 plea deal. Documents how Epstein's legal team (Dershowitz, Starr, "
             "Lefkowitz, Black) pressured prosecutors into a lenient deal.",
             "Alexander Acosta, Alan Dershowitz, Ken Starr, Jay Lefkowitz, Roy Black", "critical")
        )

    # 6. Suicide watch / MCC documents
    c.execute(
        """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
           VALUES (?, ?, ?, ?, ?)""",
        ("MCC_RECORDS", "death_circumstances",
         "Metropolitan Correctional Center records - 159 mentions of 'Suicide Watch', "
         "183 mentions of 'Associate Warden', 131 'Operations Lieutenant', "
         "108 'Psych Observation' references. Documents the circumstances around Epstein's death.",
         "Jeffrey Epstein", "critical")
    )

    # 7. Maxwell Proffer Agreement
    c.execute(
        """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
           VALUES (?, ?, ?, ?, ?)""",
        ("Signed Maxwell Proffer Agreement (Redacted).pdf", "proffer_agreement",
         "Ghislaine Maxwell's signed proffer agreement - cooperation/plea negotiation document.",
         "Ghislaine Maxwell", "critical")
    )

    # 8. Evidence list from Maxwell trial
    c.execute(
        """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
           VALUES (?, ?, ?, ?, ?)""",
        ("A. Evidence List from US v. Maxwell, 1.20-cr-00330 (SDNY 2020).pdf", "trial_evidence",
         "Complete evidence list from United States v. Maxwell criminal trial.",
         "Ghislaine Maxwell, Jeffrey Epstein", "high")
    )

    # 9. AG Bondi to FBI Director Patel letter
    c.execute(
        """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
           VALUES (?, ?, ?, ?, ?)""",
        ("2025.02.27 Letter from Attorney General Bondi to FBI Director Patel.pdf",
         "government_action",
         "2025 letter from AG Bondi directing FBI Director Patel regarding Epstein investigation files.",
         "Jeffrey Epstein", "high")
    )

    # 10. FBI Memorandum 2025
    c.execute(
        """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
           VALUES (?, ?, ?, ?, ?)""",
        ("2025.07 DOJ FBI Memorandum.pdf", "government_action",
         "2025 DOJ/FBI Memorandum regarding Epstein case materials.",
         "Jeffrey Epstein", "high")
    )

    # 11. Contact Book
    c.execute(
        """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
           VALUES (?, ?, ?, ?, ?)""",
        ("C. Contact Book (Redacted).pdf", "contact_book",
         "Epstein's contact book (redacted version). Glenn Dubin found in London entries.",
         "Jeffrey Epstein, Glenn Dubin", "high")
    )

    # 12. Travel records
    for doc_id in ["Epstein%20Travel%20Record.pdf", "Epstein%20Report%20of%20Aircraft%20Arrival.pdf"]:
        c.execute(
            """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
               VALUES (?, ?, ?, ?, ?)""",
            (doc_id, "travel_records",
             "Epstein travel/flight records documenting movements between properties.",
             "Jeffrey Epstein", "high")
        )

    # 13. Grand Jury documents mentioning forced sexual relations with Prince Andrew
    c.execute(
        """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
           VALUES (?, ?, ?, ?, ?)""",
        ("DATASET7_GRAND_JURY", "sexual_abuse_allegation",
         "Grand Jury testimony 2007: 'Did Epstein force a minor to have sexual relations with "
         "Prince Andrew, is a very different fact pattern'. Also references Dershowitz and "
         "Governor Richardson and Bill Clinton.",
         "Prince Andrew, Alan Dershowitz, Bill Clinton, Jeffrey Epstein", "critical")
    )

    # 14. Encrypted messaging
    c.execute(
        """INSERT INTO flagged_documents (doc_id, flag_type, description, people_involved, severity)
           VALUES (?, ?, ?, ?, ?)""",
        ("EFTA00037421", "encrypted_comms",
         "Epstein's sex offender registry reveals use of encrypted messaging: "
         "Signal, Telegram, WhatsApp, Confide, Skype. Suggests awareness of surveillance.",
         "Jeffrey Epstein", "high")
    )


def _load_dataset_entities(c, filename, source_label):
    path = os.path.join(DATA_DIR, filename)
    if not os.path.exists(path):
        print(f"    [!] {filename} not found, skipping")
        return
    with open(path) as f:
        data = json.load(f)

    for name, info in data.get("entities", {}).items():
        c.execute(
            """INSERT INTO grand_jury_entities (source, name, count, category, document_count)
               VALUES (?, ?, ?, ?, ?)""",
            (source_label, name, info.get("count", 0),
             info.get("category", ""), info.get("document_count", 0))
        )
        for ctx in info.get("sample_contexts", []):
            c.execute(
                "INSERT INTO grand_jury_contexts (source, entity_name, context) VALUES (?, ?, ?)",
                (source_label, name, ctx)
            )


def _build_fts(c):
    """Build full-text search indexes for fast querying."""
    c.executescript("""
    CREATE VIRTUAL TABLE IF NOT EXISTS fts_people USING fts5(name, category, role);
    INSERT INTO fts_people (name, category, role)
        SELECT name, COALESCE(category,''), COALESCE(role,'') FROM people;

    CREATE VIRTUAL TABLE IF NOT EXISTS fts_names USING fts5(name, category);
    INSERT INTO fts_names (name, category)
        SELECT name, COALESCE(category,'') FROM names_extracted;

    CREATE VIRTUAL TABLE IF NOT EXISTS fts_emails USING fts5(email, domain, associated_person);
    INSERT INTO fts_emails (email, domain, associated_person)
        SELECT email, COALESCE(domain,''), COALESCE(associated_person,'') FROM emails;

    CREATE VIRTUAL TABLE IF NOT EXISTS fts_contexts USING fts5(entity_name, context, source);
    INSERT INTO fts_contexts (entity_name, context, source)
        SELECT entity_name, context, source FROM grand_jury_contexts;

    CREATE VIRTUAL TABLE IF NOT EXISTS fts_flagged USING fts5(doc_id, flag_type, description, people_involved);
    INSERT INTO fts_flagged (doc_id, flag_type, description, people_involved)
        SELECT doc_id, flag_type, description, COALESCE(people_involved,'') FROM flagged_documents;
    """)


# =============================================================================
# SEARCH & ANALYSIS ENGINE
# =============================================================================

def get_db():
    if not os.path.exists(DB_PATH):
        print("[!] Database not found. Run: python epstein_db.py build")
        sys.exit(1)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def search_all(term):
    """Full-text search across all tables."""
    conn = get_db()
    c = conn.cursor()

    print(f"\n{'='*80}")
    print(f"  SEARCH RESULTS FOR: '{term}'")
    print(f"{'='*80}")

    # People
    c.execute("SELECT * FROM people WHERE name LIKE ? ORDER BY mention_count DESC", (f"%{term}%",))
    rows = c.fetchall()
    if rows:
        print(f"\n--- NETWORK PEOPLE ({len(rows)} results) ---")
        for r in rows:
            print(f"  {r['name']:<30} | {r['category']:<12} | mentions: {r['mention_count']:>5} | {r['role'] or ''}")

    # Connections
    c.execute("""SELECT * FROM connections
                 WHERE person_name LIKE ? OR connected_to LIKE ?
                 ORDER BY strength DESC""", (f"%{term}%", f"%{term}%"))
    rows = c.fetchall()
    if rows:
        print(f"\n--- CONNECTIONS ({len(rows)} results) ---")
        for r in rows:
            print(f"  {r['person_name']:<25} <--[{r['strength']}]--> {r['connected_to']}")

    # Emails
    c.execute("SELECT * FROM emails WHERE email LIKE ? OR associated_person LIKE ? ORDER BY occurrences DESC",
              (f"%{term}%", f"%{term}%"))
    rows = c.fetchall()
    if rows:
        print(f"\n--- EMAILS ({len(rows)} results) ---")
        for r in rows:
            person = f" ({r['associated_person']})" if r['associated_person'] else ""
            flags = []
            if r['is_personal']: flags.append("PERSONAL")
            if r['is_government']: flags.append("GOV")
            if r['is_legal']: flags.append("LEGAL")
            print(f"  {r['email']:<45} | occ: {r['occurrences']:>3} | {' '.join(flags)}{person}")

    # Names extracted
    c.execute("SELECT * FROM names_extracted WHERE name LIKE ? ORDER BY mention_count DESC LIMIT 30",
              (f"%{term}%",))
    rows = c.fetchall()
    if rows:
        print(f"\n--- EXTRACTED NAMES (top 30 of matches) ---")
        for r in rows:
            print(f"  {r['name']:<40} | {r['category']:<12} | mentions: {r['mention_count']:>5}")

    # Grand jury contexts
    c.execute("SELECT * FROM grand_jury_contexts WHERE context LIKE ? OR entity_name LIKE ?",
              (f"%{term}%", f"%{term}%"))
    rows = c.fetchall()
    if rows:
        print(f"\n--- GRAND JURY TESTIMONY ({len(rows)} results) ---")
        for r in rows:
            ctx = r['context'][:120] + "..." if len(r['context']) > 120 else r['context']
            print(f"  [{r['source']}] {r['entity_name']}: {ctx}")

    # Flagged documents
    c.execute("SELECT * FROM flagged_documents WHERE description LIKE ? OR people_involved LIKE ? OR doc_id LIKE ?",
              (f"%{term}%", f"%{term}%", f"%{term}%"))
    rows = c.fetchall()
    if rows:
        print(f"\n--- FLAGGED DOCUMENTS ({len(rows)} results) ---")
        for r in rows:
            print(f"  [{r['severity'].upper()}] {r['doc_id']}")
            print(f"    Type: {r['flag_type']}")
            print(f"    {r['description'][:150]}")
            print(f"    People: {r['people_involved']}")
            print()

    conn.close()


def show_connections(name):
    """Show all connections for a person."""
    conn = get_db()
    c = conn.cursor()

    print(f"\n{'='*80}")
    print(f"  CONNECTIONS FOR: '{name}'")
    print(f"{'='*80}")

    c.execute("""SELECT connected_to as target, strength FROM connections
                 WHERE person_name LIKE ?
                 UNION
                 SELECT person_name as target, strength FROM connections
                 WHERE connected_to LIKE ?
                 ORDER BY strength DESC""", (f"%{name}%", f"%{name}%"))
    rows = c.fetchall()
    if rows:
        for r in rows:
            bar = "#" * min(r['strength'], 40)
            print(f"  {r['target']:<30} | strength: {r['strength']:>3} | {bar}")
    else:
        print("  No connections found.")
    conn.close()


def show_docs(name):
    """Show all documents mentioning a person."""
    conn = get_db()
    c = conn.cursor()

    c.execute("SELECT doc_id FROM person_docs WHERE person_name LIKE ? ORDER BY doc_id", (f"%{name}%",))
    rows = c.fetchall()

    print(f"\n{'='*80}")
    print(f"  DOCUMENTS FOR: '{name}' ({len(rows)} docs)")
    print(f"{'='*80}")

    # Check flagged docs
    for r in rows:
        c.execute("SELECT * FROM flagged_documents WHERE doc_id = ?", (r['doc_id'],))
        flags = c.fetchall()
        flag_str = ""
        if flags:
            flag_str = f" ** FLAGGED: {', '.join(f['flag_type'] for f in flags)} **"
        print(f"  {r['doc_id']}{flag_str}")

    conn.close()


def search_emails(term=None):
    """Search or list emails."""
    conn = get_db()
    c = conn.cursor()

    if term:
        c.execute("""SELECT * FROM emails WHERE email LIKE ? OR domain LIKE ? OR associated_person LIKE ?
                      ORDER BY occurrences DESC""",
                  (f"%{term}%", f"%{term}%", f"%{term}%"))
    else:
        c.execute("SELECT * FROM emails ORDER BY occurrences DESC LIMIT 50")

    rows = c.fetchall()
    print(f"\n{'='*80}")
    print(f"  EMAILS {'matching: ' + term if term else '(top 50 by occurrence)'}")
    print(f"{'='*80}")
    for r in rows:
        person = f" -> {r['associated_person']}" if r['associated_person'] else ""
        flags = []
        if r['is_personal']: flags.append("PERSONAL")
        if r['is_government']: flags.append("GOV")
        if r['is_legal']: flags.append("LEGAL")
        tag = f" [{', '.join(flags)}]" if flags else ""
        print(f"  {r['email']:<50} | occ: {r['occurrences']:>3}{tag}{person}")
    conn.close()


def search_victims(term=None):
    """Search potential victims data."""
    conn = get_db()
    c = conn.cursor()

    if term:
        c.execute("SELECT * FROM potential_victims WHERE name LIKE ? ORDER BY mention_count DESC LIMIT 50",
                  (f"%{term}%",))
    else:
        c.execute("SELECT * FROM potential_victims ORDER BY mention_count DESC LIMIT 50")

    rows = c.fetchall()
    print(f"\n{'='*80}")
    print(f"  POTENTIAL VICTIMS {'matching: ' + term if term else '(top 50 by mention count)'}")
    print(f"{'='*80}")
    for r in rows:
        files_preview = r['files'][:80] + "..." if r['files'] and len(r['files']) > 80 else (r['files'] or "")
        print(f"  {r['name']:<40} | mentions: {r['mention_count']:>5} | {files_preview}")
    conn.close()


def show_timeline(name):
    """Show timeline for a person."""
    conn = get_db()
    c = conn.cursor()

    c.execute("SELECT year, count FROM person_years WHERE person_name LIKE ? ORDER BY year",
              (f"%{name}%",))
    rows = c.fetchall()

    print(f"\n{'='*80}")
    print(f"  TIMELINE FOR: '{name}'")
    print(f"{'='*80}")
    if rows:
        max_count = max(r['count'] for r in rows)
        for r in rows:
            bar_len = int((r['count'] / max_count) * 50) if max_count > 0 else 0
            bar = "#" * bar_len
            print(f"  {r['year']} | {r['count']:>4} | {bar}")
    else:
        print("  No timeline data found.")
    conn.close()


def find_coappearances(name1, name2):
    """Find documents where two people both appear."""
    conn = get_db()
    c = conn.cursor()

    c.execute("""SELECT a.doc_id FROM person_docs a
                 INNER JOIN person_docs b ON a.doc_id = b.doc_id
                 WHERE a.person_name LIKE ? AND b.person_name LIKE ?
                 ORDER BY a.doc_id""",
              (f"%{name1}%", f"%{name2}%"))
    rows = c.fetchall()

    print(f"\n{'='*80}")
    print(f"  CO-APPEARANCES: '{name1}' + '{name2}' ({len(rows)} docs)")
    print(f"{'='*80}")
    for r in rows:
        c.execute("SELECT * FROM flagged_documents WHERE doc_id = ?", (r['doc_id'],))
        flags = c.fetchall()
        flag_str = ""
        if flags:
            flag_str = f" ** [{', '.join(f['flag_type'] for f in flags)}] **"
        print(f"  {r['doc_id']}{flag_str}")
    conn.close()


def run_query(sql):
    """Run arbitrary SQL."""
    conn = get_db()
    c = conn.cursor()
    try:
        c.execute(sql)
        rows = c.fetchall()
        if rows:
            headers = [desc[0] for desc in c.description]
            print("\t".join(headers))
            print("-" * 80)
            for r in rows:
                print("\t".join(str(r[h]) for h in headers))
        print(f"\n({len(rows)} rows)")
    except Exception as e:
        print(f"[!] SQL Error: {e}")
    conn.close()


# =============================================================================
# DAMNING ANALYSIS - PRE-BUILT QUERIES
# =============================================================================

def run_damning_analysis():
    """Run all pre-built queries targeting the most incriminating content."""
    conn = get_db()
    c = conn.cursor()

    print("\n" + "=" * 80)
    print("  EPSTEIN NETWORK - MOST DAMNING FINDINGS ANALYSIS")
    print("=" * 80)

    # 1. CRITICAL FLAGGED DOCUMENTS
    print("\n" + "-" * 80)
    print("  1. CRITICAL FLAGGED DOCUMENTS (severity: critical)")
    print("-" * 80)
    c.execute("SELECT * FROM flagged_documents WHERE severity = 'critical' ORDER BY flag_type")
    for r in c.fetchall():
        print(f"\n  [{r['flag_type'].upper()}] {r['doc_id']}")
        print(f"  People: {r['people_involved']}")
        for line in textwrap.wrap(r['description'], 76):
            print(f"    {line}")

    # 2. POWERFUL PEOPLE DIRECTLY CONNECTED TO EPSTEIN
    print("\n" + "-" * 80)
    print("  2. POWERFUL PEOPLE DIRECTLY CONNECTED TO EPSTEIN/MAXWELL")
    print("-" * 80)
    c.execute("""SELECT p.name, p.category, p.mention_count, p.role,
                 GROUP_CONCAT(DISTINCT c.connected_to) as connects_to
                 FROM people p
                 LEFT JOIN connections c ON c.person_name = p.name
                 WHERE p.category IN ('political', 'business', 'entertainment', 'academic', 'associate')
                 GROUP BY p.name
                 ORDER BY p.mention_count DESC""")
    for r in c.fetchall():
        print(f"\n  {r['name']:<25} | {r['category']:<14} | mentions: {r['mention_count']}")
        if r['role']:
            print(f"    Role: {r['role']}")
        if r['connects_to']:
            print(f"    Connected to: {r['connects_to']}")

    # 3. NON-LEGAL PERSONAL EMAILS EXPOSED
    print("\n" + "-" * 80)
    print("  3. PERSONAL EMAILS EXPOSED (improperly redacted)")
    print("-" * 80)
    c.execute("""SELECT email, occurrences, associated_person, sample_files
                 FROM emails
                 WHERE is_personal = 1
                 ORDER BY occurrences DESC LIMIT 30""")
    for r in c.fetchall():
        person = f" -> {r['associated_person']}" if r['associated_person'] else ""
        print(f"  {r['email']:<45} | occ: {r['occurrences']:>3}{person}")

    # 4. PLEA DEAL NETWORK - ATTORNEYS WHO SECURED LENIENT DEAL
    print("\n" + "-" * 80)
    print("  4. PLEA DEAL NETWORK (attorneys who secured lenient 2007 deal)")
    print("-" * 80)
    plea_attorneys = ["Alan Dershowitz", "Ken Starr", "Jay Lefkowitz",
                      "Roy Black", "Alexander Acosta"]
    for atty in plea_attorneys:
        c.execute("SELECT * FROM people WHERE name = ?", (atty,))
        r = c.fetchone()
        if r:
            c.execute("""SELECT connected_to, strength FROM connections
                        WHERE person_name = ? ORDER BY strength DESC""", (atty,))
            conns = c.fetchall()
            conn_str = ", ".join(f"{cr['connected_to']}({cr['strength']})" for cr in conns)
            print(f"  {r['name']:<25} | mentions: {r['mention_count']:>3} | connects: {conn_str}")

    # 5. GRAND JURY TESTIMONY - MOST INCRIMINATING EXCERPTS
    print("\n" + "-" * 80)
    print("  5. GRAND JURY TESTIMONY - KEY EXCERPTS")
    print("-" * 80)
    damning_keywords = ["%minor%", "%girl%", "%sex%", "%force%", "%victim%",
                        "%recruit%", "%massage%", "%underage%", "%trafficking%"]
    seen = set()
    for kw in damning_keywords:
        c.execute("""SELECT * FROM grand_jury_contexts
                     WHERE context LIKE ? ORDER BY source""", (kw,))
        for r in c.fetchall():
            ctx_key = r['context'][:50]
            if ctx_key not in seen:
                seen.add(ctx_key)
                print(f"\n  [{r['source']}] Entity: {r['entity_name']}")
                for line in textwrap.wrap(r['context'], 76):
                    print(f"    {line}")

    # 6. LOCATIONS - PROPERTY CONNECTIONS
    print("\n" + "-" * 80)
    print("  6. KEY LOCATIONS & WHO WAS THERE")
    print("-" * 80)
    c.execute("""SELECT location, GROUP_CONCAT(person_name || '(' || count || ')') as people,
                 SUM(count) as total
                 FROM person_locations
                 GROUP BY location
                 ORDER BY total DESC""")
    for r in c.fetchall():
        print(f"\n  {r['location']} (total refs: {r['total']})")
        print(f"    People: {r['people']}")

    # 7. CO-APPEARING INDIVIDUALS (people in same documents)
    print("\n" + "-" * 80)
    print("  7. HIGH-VALUE CONNECTIONS (non-legal people co-appearing in documents)")
    print("-" * 80)
    c.execute("""SELECT c.person_name, c.connected_to, c.strength
                 FROM connections c
                 JOIN people p1 ON c.person_name = p1.name
                 JOIN people p2 ON c.connected_to = p2.name
                 WHERE p1.category NOT IN ('legal')
                   AND p2.category NOT IN ('legal')
                 ORDER BY c.strength DESC""")
    for r in c.fetchall():
        bar = "#" * min(r['strength'], 30)
        print(f"  {r['person_name']:<25} <--> {r['connected_to']:<25} [{r['strength']:>2}] {bar}")

    # 8. GOVERNMENT EMAIL DOMAINS (showing institutional involvement scope)
    print("\n" + "-" * 80)
    print("  8. GOVERNMENT & INSTITUTIONAL EMAIL DOMAINS")
    print("-" * 80)
    c.execute("""SELECT domain, COUNT(*) as email_count, SUM(occurrences) as total_occurrences
                 FROM emails
                 WHERE is_government = 1
                 GROUP BY domain
                 ORDER BY total_occurrences DESC""")
    for r in c.fetchall():
        print(f"  {r['domain']:<35} | {r['email_count']:>3} addresses | {r['total_occurrences']:>4} occurrences")

    # 9. FCA (UK Financial Conduct Authority) connection
    print("\n" + "-" * 80)
    print("  9. UK FINANCIAL CONDUCT AUTHORITY CONNECTION")
    print("-" * 80)
    c.execute("SELECT * FROM emails WHERE domain LIKE '%fca.org.uk%' ORDER BY occurrences DESC")
    for r in c.fetchall():
        print(f"  {r['email']:<45} | occ: {r['occurrences']}")

    # 10. VICTIM-RELATED DATA SUMMARY
    print("\n" + "-" * 80)
    print("  10. VICTIM DATA SUMMARY")
    print("-" * 80)
    c.execute("SELECT COUNT(*) as cnt FROM potential_victims")
    total = c.fetchone()['cnt']
    c.execute("SELECT COUNT(*) as cnt FROM potential_victims WHERE mention_count > 5")
    high_mention = c.fetchone()['cnt']
    c.execute("SELECT name, mention_count FROM potential_victims ORDER BY mention_count DESC LIMIT 20")
    top = c.fetchall()
    print(f"  Total potential victim records: {total:,}")
    print(f"  Records with 5+ mentions: {high_mention:,}")
    print(f"\n  Top 20 by mention count:")
    for r in top:
        print(f"    {r['name']:<40} | mentions: {r['mention_count']}")

    # 11. ENCRYPTED COMMUNICATIONS
    print("\n" + "-" * 80)
    print("  11. ENCRYPTED COMMUNICATIONS & DIGITAL FOOTPRINT")
    print("-" * 80)
    c.execute("""SELECT * FROM flagged_documents
                 WHERE flag_type IN ('encrypted_comms', 'personal_email_exposed')
                 ORDER BY severity DESC""")
    for r in c.fetchall():
        print(f"  [{r['severity'].upper()}] {r['doc_id']}: {r['flag_type']}")
        print(f"    {r['description'][:120]}")
        print()

    # 12. DOCUMENT CROSS-REFERENCE MATRIX
    print("\n" + "-" * 80)
    print("  12. MOST CONNECTED INDIVIDUALS (by unique document appearances)")
    print("-" * 80)
    c.execute("""SELECT person_name, COUNT(DISTINCT doc_id) as doc_count
                 FROM person_docs
                 GROUP BY person_name
                 ORDER BY doc_count DESC LIMIT 20""")
    for r in c.fetchall():
        bar = "#" * min(r['doc_count'], 40)
        print(f"  {r['person_name']:<30} | {r['doc_count']:>3} docs | {bar}")

    # 13. NAMES APPEARING IN MANY DOCUMENTS (potential key witnesses/victims)
    print("\n" + "-" * 80)
    print("  13. HIGHLY MENTIONED NAMES (non-OCR-artifact, filtered)")
    print("-" * 80)
    c.execute("""SELECT name, category, mention_count FROM names_extracted
                 WHERE category NOT IN ('unknown', '')
                   AND name NOT LIKE '%Date%'
                   AND name NOT LIKE '%Normal%'
                   AND name NOT LIKE '%Attachment%'
                   AND LENGTH(name) > 3
                 ORDER BY mention_count DESC LIMIT 30""")
    for r in c.fetchall():
        print(f"  {r['name']:<40} | {r['category']:<12} | mentions: {r['mention_count']}")

    conn.close()
    print("\n" + "=" * 80)
    print("  Analysis complete. Use 'search', 'connections', 'docs', 'query' for deeper dives.")
    print("=" * 80)


def generate_report():
    """Generate a comprehensive damning findings report to file."""
    import io
    old_stdout = sys.stdout
    sys.stdout = buffer = io.StringIO()
    run_damning_analysis()
    sys.stdout = old_stdout

    report_path = os.path.join(DATA_DIR, "DAMNING_FINDINGS_REPORT.txt")
    with open(report_path, "w") as f:
        f.write(f"EPSTEIN NETWORK - COMPREHENSIVE DAMNING FINDINGS REPORT\n")
        f.write(f"Generated by epstein_db.py analysis engine\n")
        f.write(f"{'='*80}\n\n")
        f.write(buffer.getvalue())

    print(f"[+] Report saved to: {report_path}")
    return report_path


# =============================================================================
# MAIN CLI
# =============================================================================

def print_usage():
    print("""
Epstein Network Searchable Database
====================================
Usage:
    python epstein_db.py build                     Build SQLite DB from all sources
    python epstein_db.py search <term>             Search across ALL tables
    python epstein_db.py damning                   Run all damning analysis queries
    python epstein_db.py connections <name>         Show connections for a person
    python epstein_db.py docs <name>               Show documents for a person
    python epstein_db.py emails [term]             Search/list emails
    python epstein_db.py victims [term]            Search potential victims
    python epstein_db.py timeline <name>           Show timeline for a person
    python epstein_db.py coappear <name1> <name2>  Find shared documents
    python epstein_db.py query "<sql>"             Run raw SQL query
    python epstein_db.py report                    Generate full findings report to file

Examples:
    python epstein_db.py search "Prince Andrew"
    python epstein_db.py search "girls"
    python epstein_db.py connections "Ghislaine Maxwell"
    python epstein_db.py emails mindspring
    python epstein_db.py coappear "Clinton" "Epstein"
    python epstein_db.py query "SELECT * FROM flagged_documents WHERE severity='critical'"
    python epstein_db.py timeline "Jeffrey Epstein"
""")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print_usage()
        sys.exit(0)

    cmd = sys.argv[1].lower()

    if cmd == "build":
        build_database()
    elif cmd == "search" and len(sys.argv) >= 3:
        search_all(" ".join(sys.argv[2:]))
    elif cmd == "damning":
        run_damning_analysis()
    elif cmd == "connections" and len(sys.argv) >= 3:
        show_connections(" ".join(sys.argv[2:]))
    elif cmd == "docs" and len(sys.argv) >= 3:
        show_docs(" ".join(sys.argv[2:]))
    elif cmd == "emails":
        search_emails(" ".join(sys.argv[2:]) if len(sys.argv) >= 3 else None)
    elif cmd == "victims":
        search_victims(" ".join(sys.argv[2:]) if len(sys.argv) >= 3 else None)
    elif cmd == "timeline" and len(sys.argv) >= 3:
        show_timeline(" ".join(sys.argv[2:]))
    elif cmd == "coappear" and len(sys.argv) >= 4:
        find_coappearances(sys.argv[2], " ".join(sys.argv[3:]))
    elif cmd == "query" and len(sys.argv) >= 3:
        run_query(" ".join(sys.argv[2:]))
    elif cmd == "report":
        generate_report()
    else:
        print_usage()

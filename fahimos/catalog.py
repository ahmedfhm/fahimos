"""Original editorial summaries. References support review, not certification."""
import json
from pathlib import Path

CONTENT = Path(__file__).parent / "content"
BSI = json.loads((CONTENT / "bsi.json").read_text())
REFS = {
    "BSI": ("BSI", "Grundschutz++ · NOT", BSI["source"]),
    "BSIG": ("Bundesgesetz", "BSIG § 28 · Anwendungsbereich", "https://www.gesetze-im-internet.de/bsig_2025/__28.html"),
    "GDPR": ("EU-Verordnung", "Verordnung (EU) 2016/679 · Art. 32", "https://eur-lex.europa.eu/eli/reg/2016/679/oj"),
    "ISO": ("Norm", "DIN EN ISO/IEC 27001:2024-01", "https://www.dinmedia.de/de/norm/din-en-iso-iec-27001/370680635"),
    "NIS2": ("EU-Richtlinie", "Richtlinie (EU) 2022/2555", "https://eur-lex.europa.eu/eli/dir/2022/2555/oj"),
}
# id, German, Spanish, English, supporting reference
ROWS = [
 ("INV-01","Betriebssystem erfassen","Inventariar el sistema operativo","Inventory the operating system","ISO"),
 ("UPD-01","Patchstand prüfen","Revisar actualizaciones","Review patch status","ISO"),
 ("NET-01","Lauschende Dienste inventarisieren","Inventariar servicios locales","Inventory listening services","ISO"),
 ("NET-02","Firewall-Regeln prüfen","Revisar reglas del cortafuegos","Review firewall rules","ISO"),
 ("IAM-01","Administrationsrechte prüfen","Revisar privilegios","Review privileges","ISO"),
 ("IAM-02","Mehrfaktorzugang bestätigen","Confirmar segundo factor","Confirm multifactor access","GDPR"),
 ("LOG-01","Protokollierung nachweisen","Documentar registros","Document logging","ISO"),
 ("IR-01","Meldewege prüfen","Revisar respuesta a incidentes","Review incident response","NIS2"),
 ("BK-01","Sicherung belegen","Demostrar copia reciente","Document a recent backup","BSI"),
 ("BC-01","Wiederherstellung nachweisen","Demostrar la restauración","Demonstrate recovery","BSI"),
 ("PR-01","Auftragsverarbeitung prüfen","Revisar proveedores","Review processors","GDPR"),
 ("SCP-01","Anwendungsbereich klären","Determinar aplicabilidad","Determine applicability","BSIG"),
]
CONTROLS = {r[0]:r for r in ROWS}
def title(row, lang):
    return row[{"de":1,"es":2,"en":3}[lang]]

GUIDE = {
 "de":"Bestimme Umfang und Verantwortung. Prüfe Belege und Gültigkeit. Ein Backup allein belegt keine Wiederherstellung. Dokumentiere Testumgebung, Soll- und Ist-Zeit, Integrität, Entscheidung und nächsten Termin.",
 "es":"Define el alcance y quién responde. Revisa la evidencia y su vigencia. Una copia requiere un ensayo de restauración. Documenta entorno, tiempos objetivo y real, integridad, decisión y próxima revisión.",
 "en":"Define scope and ownership. Review evidence and expiry. A backup needs a separate recovery exercise. Record the isolated environment, target and actual times, integrity checks, decision and next review.",
}
CONSENT = {
 "de":"Ich bin zur Prüfung dieses Systems berechtigt. FAHIMOS liest lokale Systemmetadaten und speichert Ergebnisse lokal. Ich bestätige diesen Prüfumfang.",
 "es":"Estoy autorizado a revisar este sistema. FAHIMOS leerá metadatos locales y guardará los resultados localmente. Confirmo este alcance.",
 "en":"I am authorised to review this system. FAHIMOS will read local system metadata and store results locally. I confirm this scope.",
}

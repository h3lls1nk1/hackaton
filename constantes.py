CACHE_FILE = ".cve_cache"   # shelve crea .cve_cache.db en el directorio actual

OSV_API_URL   = "https://api.osv.dev/v1/vulns/"          # fuente principal (sin rate limit)
NVD_API_URL   = "https://services.nvd.nist.gov/rest/json/cves/2.0"  # fallback CPEs
CIRCL_API_URL = "https://cve.circl.lu/api/cve"           # último recurso
EPSS_API_URL  = "https://api.first.org/data/v1/epss"
CISA_KEV_URL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

DELAY_NVD_KEY   = 0.6   # solo si NVD se usa como fallback con api-key
DELAY_NVD_NOKEY = 6.0   # solo si NVD se usa como fallback sin api-key
DELAY_RETRY     = 10

# ── Aliases fabricante/producto ───────────────────────────────────────────────

ALIASES = {
    "palo alto":        ["palo_alto", "paloalto", "pan-os", "panorama"],
    "check point":      ["check_point", "checkpoint", "gaia"],
    "fortinet":         ["fortinet", "fortiproxy", "fortimail", "fortimanager", "fortios"],
    "f5":               ["f5", "big-ip", "bigip", "big_ip", "icontrol"],
    "hpe aruba":        ["aruba", "clearpass", "hpe"],
    "microsoft":        ["microsoft", "windows_server", "windows_10", "windows_11",
                         "sql_server", "active_directory"],
    "oracle":           ["oracle", "oracle_database"],
    "red hat":          ["red_hat", "redhat", "enterprise_linux", "rhel"],
    "apache":           ["apache", "http_server", "httpd"],
    "splunk":           ["splunk"],
    "cyberark":         ["cyberark"],
    "zabbix":           ["zabbix"],
    "orthanc":          ["orthanc"],
    "samsung":          ["samsung", "android"],
    "linux":            ["chrony", "rsyslog"],
    "pan-os":           ["pan-os", "panos"],
    "panorama":         ["panorama"],
    "big-ip":           ["big-ip", "bigip"],
    "big-iq":           ["big-iq", "bigiq"],
    "fortiproxy":       ["fortiproxy"],
    "fortimail":        ["fortimail"],
    "fortimanager":     ["fortimanager"],
    "clearpass":        ["clearpass"],
    "windows server 2016": ["windows_server_2016", "windows_server:2016"],
    "windows server 2019": ["windows_server_2019", "windows_server:2019"],
    "windows server 2022": ["windows_server_2022", "windows_server:2022"],
    "windows 10":       ["windows_10"],
    "windows 11":       ["windows_11"],
    "sql server 2017":  ["sql_server_2017", "sql_server:2017"],
    "sql server 2019":  ["sql_server_2019", "sql_server:2019"],
    "oracle database":  ["database", "oracle_database"],
    "rhel":             ["enterprise_linux", "rhel"],
    "apache http":      ["http_server", "httpd"],
    "splunk enterprise":["splunk_enterprise"],
    "cyberark pas":     ["privileged_account", "cyberark"],
    "android":          ["android"],
    "chrony":           ["chrony"],
    "rsyslog":          ["rsyslog"],
    "zabbix":           ["zabbix"],
    "orthanc":          ["orthanc"],
}

TOKENS_PROHIBIDOS = {
        "enterprise", "server", "security", "manager", "management",
        "system", "platform", "linux", "windows", "software", "network",
        "gateway", "client", "agent", "core", "base", "plus", "suite",
        "service", "services", "cloud", "edge", "virtual", "open",
        "2019", "2022", "2016", "2017", "2018", "2020", "2021", "2023",
        "10", "11", "22h2", "23h2", "ltsc", "lts", "kb503", "rhel",
    }

# ── Criticidad interactiva (C_A) ──────────────────────────────────────────────

EJEMPLOS_CA = {
    10: "HIS, Receta Electrónica",
    9:  "Historia Clínica Digital, PACS",
    8:  "Directorio Activo, PKI",
    7:  "Firewall perimetral, VPN",
    6:  "Servidor de correo, proxy",
    5:  "Servidor de aplicaciones internas",
    4:  "Base de datos analítica",
    3:  "Servidor de ficheros",
    2:  "Servidor de impresión",
    1:  "Servidor de monitorización, logs",
}

# ── Salida consola ────────────────────────────────────────────────────────────

COLOR_SEV = {
    "CRITICAL": "\033[1;97;41m",
    "HIGH":     "\033[1;31m",
    "MEDIUM":   "\033[1;33m",
    "LOW":      "\033[1;32m",
    "":         "\033[0m",
}
COLOR_R = {
    "CRÍTICO": "\033[1;97;41m",
    "ALTO":    "\033[1;31m",
    "MEDIO":   "\033[1;33m",
    "BAJO":    "\033[1;32m",
    "?":       "\033[0m",
}
RESET = "\033[0m"

MULTIPLICADOR_RED = {
    "DMZ":                    1.1,
    "RED EXTERNA":            1.2,
    "INTERNO":                0.85,
    "INTERNO Y SEDES REMOTAS": 0.85,
}
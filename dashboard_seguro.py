"""
Dashboard de Vulnerabilidades CVE
Requisitos: pip install dash plotly pandas

Ejecutar: python dashboard_cve.py
Abrir en navegador: http://localhost:8050
"""

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from dash import Dash, dcc, html, Input, Output
import io

# ─── Datos inline (copia tu CSV aquí o carga desde archivo) ───────────────────
CSV_PATH = "final.xlsx"  # Cambia esto a la ruta real de tu archivo

def cargar_datos():
    try:
        df = pd.read_csv(CSV_PATH, encoding="utf-8-sig")
    except Exception:
        # Datos de ejemplo por si no se encuentra el archivo
        data = {
            "cve_id": ["CVE-2024-0012", "CVE-2024-0012", "CVE-2024-1086",
                        "CVE-2024-1086", "CVE-2024-0012", "CVE-2024-1086",
                        "CVE-2024-1086", "CVE-2023-4966"],
            "cvss_score": [9.8, 9.8, 7.8, 7.8, 9.8, 7.8, 7.8, 9.4],
            "cvss_severidad": ["CRITICAL","CRITICAL","HIGH","HIGH","CRITICAL","HIGH","HIGH","CRITICAL"],
            "epss_score": [0.94285, 0.94285, 0.84554, 0.84554, 0.94285, 0.84554, 0.84554, None],
            "exploit_kev": ["SÍ","SÍ","SÍ","SÍ","SÍ","SÍ","SÍ", None],
            "activo_nombre": ["VPN-GW-01","FW-PERIM-01","SRV-WEB-01","SRV-NTP-01",
                               "MGMT-PA-01","SRV-RECETA-01","SRV-PACS-01", None],
            "activo_tipo": ["VPN Gateway","Firewall Perimetral","Servidor web","Servidor NTP",
                             "Consola de gestión","Servidor de aplicación","Servidor PACS", None],
            "activo_hoja": ["Comunicaciones y Seguridad","Comunicaciones y Seguridad",
                             "Servidores y Aplicaciones","Servidores y Aplicaciones",
                             "Comunicaciones y Seguridad","Servidores y Aplicaciones",
                             "Servidores y Aplicaciones", None],
            "criticidad_activo_CA": [10.0, 10.0, 9.0, 9.0, 7.0, 8.0, 5.0, None],
            "puntuacion_R": [115.82, 115.82, 87.07, 87.07, 81.07, 77.40, 48.37, None],
            "nivel_riesgo": ["CRÍTICO","CRÍTICO","CRÍTICO","CRÍTICO","CRÍTICO","ALTO","MEDIO", None],
            "estado": ["ACTIVO","ACTIVO","ACTIVO","ACTIVO","ACTIVO","ACTIVO","ACTIVO","SIN_MATCH"],
            "tiene_match": ["SÍ","SÍ","SÍ","SÍ","SÍ","SÍ","SÍ","NO"],
        }
        df = pd.DataFrame(data)
    return df

df = cargar_datos()
df_activos = df[df["tiene_match"] == "SÍ"].copy()

# ─── Paleta de colores ────────────────────────────────────────────────────────
COLORS = {
    "CRÍTICO": "#ef4444",
    "ALTO":    "#f97316",
    "MEDIO":   "#eab308",
    "BAJO":    "#22c55e",
}
BG = "#0f172a"       # fondo principal
CARD = "#1e293b"     # fondo tarjetas
ACCENT = "#38bdf8"   # azul cian
TEXT = "#f1f5f9"
SUBTEXT = "#94a3b8"

# ─── KPIs ─────────────────────────────────────────────────────────────────────
total_vuln    = len(df)
con_match     = len(df_activos)
sin_match     = len(df[df["tiene_match"] == "NO"])
criticos      = len(df_activos[df_activos["nivel_riesgo"] == "CRÍTICO"])
en_kev        = len(df_activos[df_activos["exploit_kev"] == "SÍ"])
max_riesgo    = df_activos["puntuacion_R"].max() if not df_activos.empty else 0

# ─── Figuras ──────────────────────────────────────────────────────────────────
def fig_riesgo_barras():
    df_plot = df_activos.sort_values("puntuacion_R", ascending=True)
    colors = [COLORS.get(n, SUBTEXT) for n in df_plot["nivel_riesgo"]]
    fig = go.Figure(go.Bar(
        x=df_plot["puntuacion_R"],
        y=df_plot["activo_nombre"],
        orientation="h",
        marker_color=colors,
        text=df_plot["puntuacion_R"].round(1),
        textposition="outside",
        hovertemplate="<b>%{y}</b><br>Riesgo: %{x:.1f}<extra></extra>",
    ))
    fig.update_layout(**layout_base("Puntuación de Riesgo por Activo"))
    fig.update_xaxes(range=[0, df_plot["puntuacion_R"].max() * 1.25])
    return fig

def fig_severidad_pie():
    counts = df_activos["nivel_riesgo"].value_counts().reset_index()
    counts.columns = ["nivel", "count"]
    fig = px.pie(
        counts, names="nivel", values="count",
        color="nivel", color_discrete_map=COLORS,
        hole=0.55,
    )
    fig.update_traces(textinfo="label+percent", textfont_color=TEXT)
    fig.update_layout(**layout_base("Distribución por Nivel de Riesgo"))
    return fig

def fig_cvss_epss():
    fig = px.scatter(
        df_activos,
        x="cvss_score", y="epss_score",
        color="nivel_riesgo", color_discrete_map=COLORS,
        size="puntuacion_R", size_max=30,
        hover_name="activo_nombre",
        hover_data={"cve_id": True, "cvss_severidad": True},
        labels={"cvss_score": "CVSS Score", "epss_score": "EPSS Score",
                "nivel_riesgo": "Nivel de Riesgo"},
    )
    fig.update_layout(**layout_base("CVSS vs EPSS por Activo"))
    fig.update_xaxes(range=[0, 10.5])
    fig.update_yaxes(range=[0, 1.05])
    return fig

def fig_hoja_riesgo():
    df_g = df_activos.groupby("activo_hoja")["puntuacion_R"].mean().reset_index()
    fig = px.bar(
        df_g, x="activo_hoja", y="puntuacion_R",
        color="puntuacion_R",
        color_continuous_scale=["#22c55e", "#eab308", "#ef4444"],
        text="puntuacion_R",
    )
    fig.update_traces(texttemplate="%{text:.1f}", textposition="outside")
    fig.update_layout(**layout_base("Riesgo Medio por Categoría de Activo"),
                      coloraxis_showscale=False)
    return fig

def layout_base(title):
    return dict(
        title=dict(text=title, font=dict(color=TEXT, size=14), x=0.01),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=TEXT, family="monospace"),
        margin=dict(l=10, r=10, t=40, b=10),
        legend=dict(font=dict(color=TEXT)),
        xaxis=dict(gridcolor="#334155", linecolor="#334155"),
        yaxis=dict(gridcolor="#334155", linecolor="#334155"),
    )

# ─── App Dash ─────────────────────────────────────────────────────────────────
app = Dash(__name__)
app.title = "Dashboard CVE"

def kpi_card(titulo, valor, color=ACCENT):
    return html.Div([
        html.P(titulo, style={"color": SUBTEXT, "fontSize": "11px",
                               "margin": "0", "textTransform": "uppercase",
                               "letterSpacing": "1px"}),
        html.H2(str(valor), style={"color": color, "margin": "4px 0 0",
                                    "fontSize": "2rem", "fontFamily": "monospace"}),
    ], style={"background": CARD, "borderRadius": "8px", "padding": "16px 20px",
              "borderLeft": f"3px solid {color}", "flex": "1", "minWidth": "140px"})

def td_style(color=TEXT):
    return {"padding": "8px 12px", "color": color, "fontSize": "12px",
            "whiteSpace": "nowrap"}

app.layout = html.Div([
    # Header
    html.Div([
        html.H1("🛡️ Dashboard de Vulnerabilidades CVE",
                style={"color": TEXT, "margin": 0, "fontSize": "1.4rem"}),
        html.P(f"Informe generado: {df['fecha_informe'].iloc[0] if 'fecha_informe' in df.columns else '—'}",
               style={"color": SUBTEXT, "margin": "4px 0 0", "fontSize": "12px"}),
    ], style={"marginBottom": "24px"}),

    # KPIs
    html.Div([
        kpi_card("Total Vulnerabilidades", total_vuln),
        kpi_card("Con Match Inventario",   con_match, "#22c55e"),
        kpi_card("Nivel CRÍTICO",          criticos,   "#ef4444"),
        kpi_card("En CISA KEV",            en_kev,     "#a855f7"),
        kpi_card("Riesgo Máximo",          f"{max_riesgo:.1f}", "#ef4444"),
    ], style={"display": "flex", "gap": "12px", "flexWrap": "wrap",
              "marginBottom": "24px"}),

    # Gráficos fila 1
    html.Div([
        dcc.Graph(figure=fig_riesgo_barras(), style={"flex": "2", "minWidth": "300px"}),
        dcc.Graph(figure=fig_severidad_pie(), style={"flex": "1", "minWidth": "250px"}),
    ], style={"display": "flex", "gap": "12px", "marginBottom": "12px"}),

    # Gráficos fila 2
    html.Div([
        dcc.Graph(figure=fig_cvss_epss(),   style={"flex": "1", "minWidth": "280px"}),
        dcc.Graph(figure=fig_hoja_riesgo(), style={"flex": "1", "minWidth": "280px"}),
    ], style={"display": "flex", "gap": "12px", "marginBottom": "24px"}),

    # Tabla de detalle
    html.H3("Detalle de Vulnerabilidades", style={"color": TEXT, "fontSize": "1rem",
                                                    "marginBottom": "12px"}),
    html.Div([
        html.Table([
            html.Thead(html.Tr([
                html.Th(c, style={"padding": "8px 12px", "color": ACCENT,
                                   "fontSize": "11px", "textTransform": "uppercase",
                                   "borderBottom": f"1px solid #334155",
                                   "whiteSpace": "nowrap"})
                for c in ["CVE ID", "Activo", "Tipo", "Red", "Criticidad", "CVSS", "EPSS", "KEV", "Riesgo (R)", "Nivel"]
            ])),
            html.Tbody([
                html.Tr([
                    html.Td(row["cve_id"],         style=td_style("#38bdf8")),
                    html.Td(row["activo_nombre"],   style=td_style()),
                    html.Td(row["activo_tipo"],     style=td_style()),
                    html.Td(row.get("red_activo", "—"), style=td_style()),
                    html.Td(f"{row['criticidad_activo_CA']:.0f}" if pd.notna(row.get("criticidad_activo_CA")) else "—",
                    style=td_style(ACCENT)),
                    html.Td(f"{row['cvss_score']:.1f}", style=td_style()),
                    html.Td(f"{row['epss_score']:.2%}" if pd.notna(row.get("epss_score")) else "—",
                            style=td_style()),
                    html.Td(row.get("exploit_kev", "—"), style=td_style(
                        "#ef4444" if row.get("exploit_kev") == "SÍ" else TEXT)),
                    html.Td(f"{row['puntuacion_R']:.1f}", style=td_style()),
                    html.Td(row["nivel_riesgo"],
                            style=td_style(COLORS.get(row["nivel_riesgo"], TEXT))),
                ], style={"borderBottom": "1px solid #1e293b"})
                for _, row in df_activos.iterrows()
            ]),
        ], style={"width": "100%", "borderCollapse": "collapse"}),
    ], style={"background": CARD, "borderRadius": "8px", "padding": "16px",
              "overflowX": "auto"}),

], style={"background": BG, "minHeight": "100vh", "padding": "24px",
          "fontFamily": "monospace, sans-serif", "maxWidth": "1400px", "margin": "0 auto"})

if __name__ == "__main__":
    app.run(debug=True)
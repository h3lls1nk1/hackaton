import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from dash import Dash, dcc, html, Input, Output, State, no_update, ALL
import io
import requests  # <-- Necesario para hacer la petición a la API

# ─── Datos inline (copia tu CSV aquí o carga desde archivo) ───────────────────
CSV_PATH = "final.xlsx"

def cargar_datos():
    try:
        df = pd.read_csv(CSV_PATH, encoding="utf-8-sig")
    except Exception:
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

# Mapeo temporal ficticio CVE -> CWE (Ya que la API de Mitre requiere ID de CWE)
# Si en tu archivo de excel real tienes una columna 'cwe_id', borra esto y usa tu columna directamente.
MAPEO_CVE_CWE = {
    "CVE-2024-0012": "416",  # Use After Free
    "CVE-2024-1086": "787",  # Out-of-bounds Write
    "CVE-2023-4966": "119"   # Improper Restriction of Operations within the Bounds of a Memory Buffer
}

# ─── Paleta de colores ────────────────────────────────────────────────────────
COLORS = {
    "CRÍTICO": "#ef4444",
    "ALTO":    "#f97316",
    "MEDIO":   "#eab308",
    "BAJO":    "#22c55e",
}
BG = "#0f172a"       
CARD = "#1e293b"     
ACCENT = "#38bdf8"   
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

# def fig_cvss_epss():
#     fig = px.scatter(
#         df_activos,
#         x="cvss_score", y="epss_score",
#         color="nivel_riesgo", color_discrete_map=COLORS,
#         size="puntuacion_R", size_max=30,
#         hover_name="activo_nombre",
#         hover_data={"cve_id": True, "cvss_severidad": True},
#         labels={"cvss_score": "CVSS Score", "epss_score": "EPSS Score",
#                 "nivel_riesgo": "Nivel de Riesgo"},
#     )
#     fig.update_layout(**layout_base("CVSS vs EPSS por Activo"))
#     fig.update_xaxes(range=[0, 10.5])
#     fig.update_yaxes(range=[0, 1.05])
#     return fig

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
    # ─── ESTRUCTURA DEL MODAL (Oculto por defecto usando CSS display) ─────────
    html.Div([
        html.Div([
            html.Div([
                html.H2("Mitigaciones del CWE", id="modal-titulo", style={"color": ACCENT, "margin": 0, "fontSize": "1.2rem"}),
                html.Button("✕", id="btn-cerrar-modal", style={
                    "background": "none", "border": "none", "color": SUBTEXT, 
                    "fontSize": "1.5rem", "cursor": "pointer"
                })
            ], style={"display": "flex", "justifyContent": "space-between", "alignItems": "center", "marginBottom": "16px"}),
            
            # Contenido dinámico que rellenará el Callback
            html.Div(id="modal-contenido", style={"maxHeight": "400px", "overflowY": "auto", "color": TEXT, "fontSize": "13px"})
        ], style={
            "background": CARD, "width": "90%", "maxWidth": "600px", 
            "borderRadius": "8px", "padding": "24px", "boxShadow": "0 4px 20px rgba(0,0,0,0.5)"
        })
    ], id="cve-modal", style={
        "display": "none", "position": "fixed", "zIndex": "1000", 
        "left": "0", "top": "0", "width": "100%", "height": "100%", 
        "backgroundColor": "rgba(15, 23, 42, 0.8)", "justifyContent": "center", "alignItems": "center"
    }),

    # Header
    html.Div([
        html.H1("🛡️ Dashboard de Vulnerabilidades CVE SERGAS",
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
                    # MODIFICACIÓN: Convertimos el CVE ID en un botón clickable con un 'id' dinámico serializado en un diccionario (Pattern Matching Callbacks)
                    html.Td(
                        html.Button(
                            row["cve_id"], 
                            id={"type": "btn-cve", "index": f"{i}-{row['cve_id']}"}, 
                            n_clicks=0,
                            style={
                                "background": "none", "border": "none", "color": "#38bdf8", 
                                "textDecoration": "underline", "cursor": "pointer", 
                                "fontFamily": "monospace", "padding": "0", "textAlign": "left"
                            }
                        ),
                        style=td_style()
                    ),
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
                for i, row in df_activos.reset_index().iterrows()
            ]),
        ], style={"width": "100%", "borderCollapse": "collapse"}),
    ], style={"background": CARD, "borderRadius": "8px", "padding": "16px",
              "overflowX": "auto"}),

    # Gráficos fila 2
    html.Div([
        # dcc.Graph(figure=fig_cvss_epss(),   style={"flex": "1", "minWidth": "280px"}),
        dcc.Graph(figure=fig_hoja_riesgo(), style={"flex": "1", "minWidth": "280px"}),
    ], style={"display": "flex", "gap": "12px", "marginBottom": "24px"}),


], style={"background": BG, "minHeight": "100vh", "padding": "24px",
          "fontFamily": "monospace, sans-serif"})

# ─── CALLBACK PARA TRAER MITIGACIONES Y CONTROLAR EL MODAL ─────────────────────
@app.callback(
    Output("cve-modal", "style"),
    Output("modal-titulo", "children"),
    Output("modal-contenido", "children"),
    Input({"type": "btn-cve", "index": ALL}, "n_clicks"),  # <-- CAMBIADO AQUÍ: State.ALL por ALL
    Input("btn-cerrar-modal", "n_clicks"),
    State("cve-modal", "style"),
    prevent_initial_call=True
)
def gestionar_modal(cve_clicks, cerrar_click, estilo_actual):
    from dash import callback_context
    ctx = callback_context

    if not ctx.triggered:
        return no_update

    # Detectar qué disparó el callback
    disparador = ctx.triggered[0]["prop_id"]

    # Si se pulsó el botón de cerrar
    if "btn-cerrar-modal" in disparador:
        estilo_actual["display"] = "none"
        return estilo_actual, no_update, no_update

    # Si se pulsó algún CVE de la lista
    if "btn-cve" in disparador:
        # Extraer el nombre del CVE desde el ID del componente disparado
        import json
        prop_id_dict = json.loads(disparador.split(".")[0])
        partes = prop_id_dict["index"].split("-")
        cve_pulsado = "-".join(partes[1:])

        desc_cve = df_activos[df_activos["cve_id"] == cve_pulsado]["descripcion"].iloc[0] \
           if cve_pulsado in df_activos["cve_id"].values else "Sin descripción disponible."
        
        cvss_vector = df_activos[df_activos["cve_id"] == cve_pulsado]["cvss_vector"].iloc[0] \
              if cve_pulsado in df_activos["cve_id"].values else "—"
        
        # Verificar si el botón realmente fue clickeado (evitar activaciones vacías)
        valores_clicks = ctx.triggered[0]["value"]
        if not valores_clicks or valores_clicks == 0:
            return no_update

        # Mapear el CVE a su correspondiente CWE ID
        # (Si tu df tiene columna cwe_id, aquí harías: df[df['cve_id'] == cve_pulsado]['cwe_id'].iloc[0])
        cwe_id = MAPEO_CVE_CWE.get(cve_pulsado, "416") # Por defecto 416 si no está en la lista simulada

        titulo_modal = f"Mitigaciones para {cve_pulsado} (CWE-{cwe_id})"
        
        # --- Petición API a MITRE ---
        url_api = f"https://cwe-api.mitre.org/api/v1/cwe/weakness/{cwe_id}"
        
        try:
            res = requests.get(url_api, timeout=5)
            if res.status_code == 200:
                datos_api = res.json()
                
                # CORRECCIÓN: Entramos directo a 'Weaknesses' sin pasar por 'CWE_Data_Feed'
                weaknesses = datos_api.get("Weaknesses", [])
                
                if weaknesses:
                    weakness = weaknesses[0]
                    mitigaciones = weakness.get("PotentialMitigations", [])
                    
                    if not mitigaciones:
                        contenido_html = html.P("No se encontraron mitigaciones específicas registradas en MITRE para este CWE.", 
                                                style={"color": SUBTEXT})
                    else:
                        lista_mitigaciones = []
                        
                        # Si la API devuelve un diccionario suelto (una sola mitigación), lo volvemos lista
                        if isinstance(mitigaciones, dict):
                            mitigaciones = [mitigaciones]
                            
                        for mit in mitigaciones:
                            # Fíjate que en tu JSON 'Phase' viene como una lista, manejamos ambos casos:
                            fase = mit.get("Phase", "N/A")
                            if isinstance(fase, list):
                                fase = ", ".join(fase)
                                
                            strategy = mit.get("Strategy", "Mitigación General")
                            desc = mit.get("Description", "")
                            
                            lista_mitigaciones.append(html.Div([
                                html.Div([
                                    html.Strong(f"Estrategia: {strategy}", style={"color": ACCENT}),
                                    html.Span(f" ({fase})", style={"color": SUBTEXT, "fontSize": "11px"})
                                ], style={"marginBottom": "6px"}),
                                html.P(desc, style={"marginTop": "0px", "marginBottom": "16px", "textAlign": "justify", "lineHeight": "1.4"})
                            ], style={"borderBottom": "1px solid #334155", "paddingBottom": "10px", "marginBottom": "12px"}))
                            
                        contenido_html = html.Div([
                            html.Div([
                                html.Strong("Descripción del CVE", style={"color": ACCENT, "fontSize": "13px"}),
                                html.P(desc_cve, style={"marginTop": "6px", "marginBottom": "0",
                                                        "textAlign": "justify", "lineHeight": "1.5",
                                                        "color": TEXT}),
                            ], style={"borderBottom": "1px solid #334155", "paddingBottom": "16px", "marginBottom": "16px"}),

                            html.Strong("Mitigaciones del CWE", style={"color": ACCENT, "fontSize": "13px"}),
                            html.Div(lista_mitigaciones, style={"marginTop": "10px"}),

                            html.Div([
                                html.Strong("Vector CVSS", style={"color": ACCENT, "fontSize": "13px"}),
                                html.P(cvss_vector, style={"marginTop": "6px", "marginBottom": "0",
                                                            "fontFamily": "monospace", "fontSize": "12px",
                                                            "color": SUBTEXT, "wordBreak": "break-all"}),
                            ], style={"paddingTop": "16px", "marginTop": "16px"}),

                            html.Div([
                                html.Button("Enviar alerta", id="btn-enviar-alerta", n_clicks=0, style={
                                    "background": "#ef4444", "border": "none", "color": TEXT,
                                    "padding": "10px 20px", "borderRadius": "6px", "cursor": "pointer",
                                    "fontFamily": "monospace", "fontSize": "13px", "fontWeight": "bold",
                                    "marginTop": "20px", "width": "100%",
                                })
                            ], style={"textAlign": "center"}),
                        ])
                else:
                    contenido_html = html.P("Estructura JSON inesperada: Falta el nodo principal de 'Weaknesses'.")
            else:
                contenido_html = html.P(f"Error al consultar la API de MITRE (Código: {res.status_code})")
        except Exception as e:
            contenido_html = html.P(f"Error de conexión con la API: {str(e)}")

        # Mostrar el modal cambiando el display a 'flex'
        estilo_actual["display"] = "flex"
        return estilo_actual, titulo_modal, contenido_html

    return estilo_actual, no_update, no_update


if __name__ == "__main__":
    app.run(debug=True)
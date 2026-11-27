<?php
/**
 * Plugin Name: Mi Contacto Ligero (Reemplazo WPForms)
 * Plugin URI: https://github.com/ReinosDeLeyenda/mi-contacto-ligero
 * Description: Reemplaza WPForms con editor visual, GDPR, Honeypot con bloqueo de IP y diagnóstico de correo.
 * Version: 1.0.11
 * Author: Reinos de Leyenda
 */

if (!defined('ABSPATH')) exit;

class Mi_Contacto_Ligero {
    private $option_name = 'mcl_formularios_importados';
    private $blocked_ips_option = 'mcl_ips_bloqueadas';
    private $last_mail_error = '';

    public function __construct() {
        add_action('init', [$this, 'verificar_ip_bloqueada'], 1);
        add_action('admin_menu', [$this, 'crear_menu_admin']);
        add_action('init', [$this, 'procesar_formulario']);
        add_action('wp_mail_failed', [$this, 'capturar_error_mail']);
        add_action('init', function() {
            if (!shortcode_exists('wpforms')) {
                add_shortcode('wpforms', [$this, 'renderizar_formulario']);
            }
        }, 99);
    }

    public function capturar_error_mail($wp_error) {
        if (is_wp_error($wp_error)) {
            $this->last_mail_error = $wp_error->get_error_message();
        }
    }

    public function verificar_ip_bloqueada() {
        if (is_admin()) return;
        $ip = $this->obtener_ip();
        $bloqueadas = get_option($this->blocked_ips_option, []);
        if (in_array($ip, $bloqueadas)) {
            status_header(403);
            wp_die('Acceso denegado por actividad automatizada.', 'Bloqueado', ['response' => 403]);
        }
    }

    private function obtener_ip() {
        return $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    }

    private function bloquear_ip_actual($motivo = '') {
        $ip = $this->obtener_ip();
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return;
        }
        $bloqueadas = get_option($this->blocked_ips_option, []);
        if (!in_array($ip, $bloqueadas, true)) {
            $bloqueadas[] = $ip;
            update_option($this->blocked_ips_option, $bloqueadas);
        }
    }

    private function consultar_intel_ip($ip) {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return ['asn' => 'Red local / Privada', 'isp' => 'N/A', 'country' => 'Local', 'abuse' => 'N/A'];
        }
        $cache_key = 'mcl_ip_intel_' . md5($ip);
        $cached = get_transient($cache_key);
        if (is_array($cached)) {
            return $cached;
        }

        $info = ['asn' => 'Desconocido', 'isp' => 'Desconocido', 'country' => 'Desconocido', 'abuse' => 'Sin API Key'];
        $res = wp_remote_get("http://ip-api.com{$ip}?fields=status,country,city,isp,as", ['timeout' => 5]);
        if (!is_wp_error($res) && wp_remote_retrieve_response_code($res) === 200) {
            $data = json_decode(wp_remote_retrieve_body($res), true);
            if (($data['status'] ?? '') === 'success') {
                $info['asn'] = !empty($data['as']) ? $data['as'] : 'Sin ASN';
                $info['isp'] = !empty($data['isp']) ? $data['isp'] : 'Desconocido';
                $info['country'] = trim(($data['city'] ?? '') . ', ' . ($data['country'] ?? ''), ', ');
            }
        }

        $api_key = trim((string)get_option('mcl_abuseipdb_key', ''));
        if ($api_key !== '') {
            $ab = wp_remote_get("https://abuseipdb.com" . urlencode($ip) . "&maxAgeInDays=90", [
                'timeout' => 5,
                'headers' => ['Key' => $api_key, 'Accept' => 'application/json']
            ]);
            if (!is_wp_error($ab) && wp_remote_retrieve_response_code($ab) === 200) {
                $ab_data = json_decode(wp_remote_retrieve_body($ab), true);
                if (isset($ab_data['data']['abuseConfidenceScore'])) {
                    $score = intval($ab_data['data']['abuseConfidenceScore']);
                    $reports = intval($ab_data['data']['totalReports'] ?? 0);
                    $info['abuse'] = "{$score}% ({$reports} reportes)";
                }
            }
        }

        set_transient($cache_key, $info, DAY_IN_SECONDS);
        return $info;
    }

    public function crear_menu_admin() {
        add_menu_page('Contacto Ligero', 'Contacto Ligero', 'manage_options', 'mi-contacto-ligero', [$this, 'pagina_admin'], 'dashicons-email-alt');
    }

    public function pagina_admin() {
        $formularios = get_option($this->option_name, []);

        if (isset($_POST['mcl_importar']) && check_admin_referer('mcl_importar_nonce')) {
            $posts = get_posts(['post_type' => 'wpforms', 'posts_per_page' => -1, 'post_status' => 'any']);
            $contador = 0;
            foreach ($posts as $p) {
                $data = json_decode($p->post_content, true);
                if (!empty($data['fields'])) {
                    $raw_email = $data['settings']['notifications']['email'] ?? '';
                    if (empty($raw_email) || strpos($raw_email, '{admin_email}') !== false) {
                        $raw_email = get_option('admin_email');
                    }
                    $campos_limpios = [];
                    foreach ($data['fields'] as $f) {
                        $t = $f['type'] ?? 'text';
                        if ($t === 'gdpr-checkbox' || $t === 'checkbox') continue;
                        $campos_limpios[] = [
                            'label' => $f['label'] ?? 'Campo',
                            'type' => in_array($t, ['email', 'textarea', 'select', 'tel', 'number', 'url', 'info']) ? $t : 'text',
                            'required' => !empty($f['required']) ? 1 : 0,
                            'placeholder' => $f['placeholder'] ?? '',
                            'choices' => !empty($f['choices']) ? implode(', ', array_column($f['choices'], 'label')) : ''
                        ];
                    }
                    $formularios[$p->ID] = [
                        'titulo' => $p->post_title,
                        'campos' => $campos_limpios,
                        'email_destino' => $raw_email,
                        'asunto' => $data['settings']['notifications']['subject'] ?? 'Nuevo mensaje desde la web',
                        'mensaje_exito' => wp_strip_all_tags($data['settings']['confirmations']['message'] ?? 'Gracias por contactar.'),
                        'texto_gdpr' => 'He leído y acepto la política de privacidad (GDPR).'
                    ];
                    $contador++;
                }
            }
            update_option($this->option_name, $formularios);
            echo '<div class="notice notice-success"><p>Importados <strong>' . $contador . '</strong> formularios.</p></div>';
        }

        if (isset($_POST['mcl_guardar_form']) && check_admin_referer('mcl_edit_nonce')) {
            $edit_id = intval($_POST['edit_id']);
            if (isset($formularios[$edit_id])) {
                $nuevos_campos = [];
                if (!empty($_POST['campo_label']) && is_array($_POST['campo_label'])) {
                    foreach ($_POST['campo_label'] as $idx => $lbl) {
                        $lbl = sanitize_text_field($lbl);
                        if ($lbl === '') continue;
                        $nuevos_campos[] = [
                            'label' => $lbl,
                            'type' => sanitize_text_field($_POST['campo_type'][$idx] ?? 'text'),
                            'required' => !empty($_POST['campo_req'][$idx]) ? 1 : 0,
                            'placeholder' => sanitize_text_field($_POST['campo_ph'][$idx] ?? ''),
                            'choices' => sanitize_text_field($_POST['campo_choices'][$idx] ?? '')
                        ];
                    }
                }
                $formularios[$edit_id] = [
                    'titulo' => sanitize_text_field($_POST['titulo']),
                    'email_destino' => sanitize_email($_POST['email_destino']),
                    'asunto' => sanitize_text_field($_POST['asunto']),
                    'mensaje_exito' => sanitize_text_field($_POST['mensaje_exito']),
                    'texto_gdpr' => wp_kses_post($_POST['texto_gdpr']),
                    'campos' => $nuevos_campos
                ];
                update_option($this->option_name, $formularios);
                echo '<div class="notice notice-success"><p>Formulario actualizado.</p></div>';
            }
        }

        if (isset($_POST['mcl_save_abuse_key']) && check_admin_referer('mcl_abuse_nonce')) {
            update_option('mcl_abuseipdb_key', sanitize_text_field($_POST['mcl_abuseipdb_key'] ?? ''));
            echo '<div class="notice notice-success"><p>API Key de AbuseIPDB guardada.</p></div>';
        }

        if (isset($_POST['mcl_test_mail']) && check_admin_referer('mcl_test_nonce')) {
            $test_to = sanitize_email($_POST['test_email_to']);
            $ok = $this->enviar_correo_seguro($test_to, 'Prueba - Reinos de Leyenda', 'Correo de prueba OK.');
            if ($ok) {
                echo '<div class="notice notice-success"><p>Enviado a <strong>' . esc_html($test_to) . '</strong>.</p></div>';
            } else {
                $err = $this->last_mail_error ?: 'El servidor rechazó el envío.';
                echo '<div class="notice notice-error"><p><strong>Error:</strong> ' . esc_html($err) . '</p></div>';
            }
        }

        if (isset($_GET['desbloquear_ip']) && check_admin_referer('mcl_unblock_nonce')) {
            $ip_a_borrar = sanitize_text_field($_GET['desbloquear_ip']);
            $bloqueadas = array_diff(get_option($this->blocked_ips_option, []), [$ip_a_borrar]);
            update_option($this->blocked_ips_option, $bloqueadas);
            echo '<div class="notice notice-info"><p>IP desbloqueada.</p></div>';
        }

        $ips = get_option($this->blocked_ips_option, []);
        $editando_id = isset($_GET['editar']) ? intval($_GET['editar']) : 0;
        echo '<div class="wrap"><h1>Mi Contacto Ligero (v1.0.11)</h1>';

        if ($editando_id && isset($formularios[$editando_id])) {
            $f = $formularios[$editando_id];
            echo '<p><a href="' . admin_url('admin.php?page=mi-contacto-ligero') . '" class="button">&larr; Volver</a></p>';
            echo '<h2>Editando: ' . esc_html($f['titulo']) . '</h2>';
            echo '<form method="post" style="background:#fff;padding:20px;border:1px solid #ccd0d4;max-width:100%;width:100%;box-sizing:border-box;">';
            wp_nonce_field('mcl_edit_nonce');
            echo '<input type="hidden" name="edit_id" value="' . $editando_id . '"><table class="form-table">';
            echo '<tr><th>Título</th><td><input type="text" name="titulo" value="' . esc_attr($f['titulo']) . '" class="regular-text"></td></tr>';
            echo '<tr><th>Email destino</th><td><input type="email" name="email_destino" value="' . esc_attr($f['email_destino']) . '" class="regular-text" required></td></tr>';
            echo '<tr><th>Asunto</th><td><input type="text" name="asunto" value="' . esc_attr($f['asunto']) . '" class="regular-text"></td></tr>';
            echo '<tr><th>Mensaje éxito</th><td><input type="text" name="mensaje_exito" value="' . esc_attr($f['mensaje_exito']) . '" class="large-text"></td></tr>';
            $gdpr_val = $f['texto_gdpr'] ?? 'He leído y acepto la política de privacidad (GDPR).';
            echo '<tr><th>Texto GDPR</th><td><input type="text" name="texto_gdpr" value="' . esc_attr($gdpr_val) . '" class="large-text"></td></tr>';
            echo '</table><h3>Campos</h3><table class="widefat striped" id="mcl-campos-table">';
            echo '<style>
#mcl-campos-table{width:100%;table-layout:fixed;}
#mcl-campos-table th:nth-child(1){width:22%;}
#mcl-campos-table th:nth-child(2){width:16%;}
#mcl-campos-table th:nth-child(3){width:31%;}
#mcl-campos-table th:nth-child(4){width:19%;}
#mcl-campos-table th:nth-child(5){width:7%;}
#mcl-campos-table th:nth-child(6){width:5%;text-align:center;}
#mcl-campos-table input, #mcl-campos-table select, #mcl-campos-table textarea{width:100%;box-sizing:border-box;} #mcl-campos-table textarea{height:36px;min-height:36px;overflow:hidden;resize:none;transition:height .18s ease;} #mcl-campos-table textarea:focus{height:110px;overflow:auto;resize:vertical;} #mcl-campos-table input:disabled, #mcl-campos-table select:disabled{opacity:0.35;cursor:not-allowed;} #mcl-campos-table td{vertical-align:middle;}
.mcl-tip{position:relative;display:inline-block;width:17px;height:17px;line-height:17px;text-align:center;border-radius:50%;background:#2271b1;color:#fff;font-size:11px;font-weight:700;cursor:help;margin-left:4px;}
.mcl-tip:hover::after{content:attr(data-tip);position:absolute;bottom:135%;left:50%;transform:translateX(-50%);background:#1d2327;color:#fff;padding:8px 10px;border-radius:5px;font-size:12px;font-weight:400;line-height:1.4;white-space:normal;width:230px;z-index:99999;box-shadow:0 4px 12px rgba(0,0,0,0.45);border:1px solid #3c434a;pointer-events:none;text-align:left;}
.mcl-tip:hover::before{content:"";position:absolute;bottom:115%;left:50%;transform:translateX(-50%);border:6px solid transparent;border-top-color:#1d2327;z-index:99999;}
</style>
<thead><tr>
<th>Etiqueta <span class="mcl-tip" data-tip="Título visible encima del campo (y nombre del dato que recibirás en el correo).">?</span></th>
<th>Tipo <span class="mcl-tip" data-tip="Formato del campo: Texto, Email, Área de texto, Select (desplegable) o Texto informativo de solo lectura.">?</span></th>
<th>Placeholder / Contenido <span class="mcl-tip" data-tip="Texto de ejemplo dentro de la caja. Si el tipo es Texto informativo, escribe aquí el texto o HTML que leerán los usuarios.">?</span></th>
<th>Opciones (Select) <span class="mcl-tip" data-tip="Solo para campos tipo Select: escribe las opciones del desplegable separadas por comas (Ej: Duda, Bug, Donación).">?</span></th>
<th>Req <span class="mcl-tip" data-tip="Si marcas Sí, el usuario no podrá enviar el formulario sin rellenar este campo.">?</span></th>
<th></th>
</tr></thead><tbody>';
            foreach ($f['campos'] as $c) {
                echo '<tr><td><input type="text" name="campo_label[]" value="' . esc_attr($c['label']) . '" required></td>';
                echo '<td><select name="campo_type[]" onchange="mclToggleRow(this)">';
                $tipos = ['text'=>'Texto','email'=>'Email','textarea'=>'Área texto','select'=>'Select','tel'=>'Tel','number'=>'Num','info'=>'Texto informativo'];
                foreach ($tipos as $val=>$nom) {
                    echo '<option value="' . $val . '" ' . selected($c['type'], $val, false) . '>' . $nom . '</option>';
                }
                echo '</select></td><td><textarea name="campo_ph[]" rows="1">' . esc_textarea($c['placeholder'] ?? '') . '</textarea></td>';
                $ch_val = is_array($c['choices'] ?? '') ? '' : ($c['choices'] ?? '');
                echo '<td><input type="text" name="campo_choices[]" value="' . esc_attr($ch_val) . '" ' . ($c['type'] !== 'select' ? 'disabled placeholder="Solo Select"' : 'placeholder="Opción 1, Opción 2"') . '></td>';
                echo '<td><select name="campo_req[]"><option value="1" ' . selected(!empty($c['required']), true, false) . '>Sí</option>';
                echo '<option value="0" ' . selected(empty($c['required']), true, false) . '>No</option></select></td>';
                echo '<td><button type="button" class="button" onclick="this.closest(\'tr\').remove()">X</button></td></tr>';
            }
            echo '</tbody></table><p><button type="button" class="button" onclick="mclAddRow()">+ Añadir campo</button></p>';
            echo '<p><input type="submit" name="mcl_guardar_form" class="button button-primary button-large" value="Guardar cambios"></p></form>';
            echo '<script>
function mclToggleRow(sel){
    const tr = sel.closest("tr");
    const isSelect = sel.value === "select";
    const isInfo = sel.value === "info";
    const ch = tr.querySelector("input[name=\"campo_choices[]\"]");
    const ph = tr.querySelector("textarea[name=\"campo_ph[]\"]");
    const rq = tr.querySelector("select[name=\"campo_req[]\"]");
    if(ch){ ch.disabled = !isSelect; ch.placeholder = isSelect ? "Opción 1, Opción 2" : "Solo Select"; if(!isSelect) ch.value = ""; }
    
    if(rq){ rq.disabled = isInfo; if(isInfo) rq.value = "0"; }
}
function mclAddRow(){
    const tb = document.querySelector("#mcl-campos-table tbody");
    const tr = tb.rows[0].cloneNode(true);
    tr.querySelectorAll("input, textarea").forEach(i => i.value = "");
    const sel = tr.querySelector("select[name=\"campo_type[]\"]");
    if(sel){ sel.value = "text"; mclToggleRow(sel); }
    tb.appendChild(tr);
}
</script>';
        } else {
            echo '<div style="display:flex;gap:20px;margin-bottom:20px;"><form method="post" style="background:#fff;padding:15px;border:1px solid #ccd0d4;">';
            wp_nonce_field('mcl_importar_nonce');
            echo '<strong>Importar:</strong><br><br><input type="submit" name="mcl_importar" class="button button-primary" value="Importar de WPForms"></form>';
            echo '<form method="post" style="background:#fff;padding:15px;border:1px solid #ccd0d4;">';
            wp_nonce_field('mcl_test_nonce');
            echo '<strong>Probar correo:</strong><br><br><input type="email" name="test_email_to" value="' . esc_attr(get_option('admin_email')) . '" required> ';
            echo '<input type="submit" name="mcl_test_mail" class="button" value="Enviar prueba"></form></div>';
            echo '<h2>Formularios</h2><table class="wp-list-table widefat fixed striped"><thead><tr><th>Shortcode</th><th>Título</th><th>Destino</th><th>Acción</th></tr></thead><tbody>';
            foreach ($formularios as $id => $f) {
                $ed_url = admin_url('admin.php?page=mi-contacto-ligero&editar=' . $id);
                echo '<tr><td><code>[wpforms id="' . esc_attr($id) . '"]</code></td><td>' . esc_html($f['titulo']) . '</td>';
                echo '<td>' . esc_html($f['email_destino']) . '</td><td><a href="' . $ed_url . '" class="button button-primary">Editar</a></td></tr>';
            }
            echo '</tbody></table><h2 style="margin-top:30px;">IPs Bloqueadas (' . count($ips) . ')</h2><ul>';
            foreach ($ips as $ip) {
                $url = wp_nonce_url(admin_url('admin.php?page=mi-contacto-ligero&desbloquear_ip=' . urlencode($ip)), 'mcl_unblock_nonce');
                echo '<li>' . esc_html($ip) . ' - <a href="' . $url . '">Desbloquear</a></li>';
            }
            echo '</ul>';
        }
        echo '</div>';
    }

    private function enviar_correo_seguro($to, $subject, $body, $reply_to = '') {
        if (empty($to) || strpos($to, '{admin_email}') !== false) {
            $to = get_option('admin_email');
        }
        $domain = parse_url(home_url(), PHP_URL_HOST);
        $from_email = 'wordpress@' . preg_replace('/^www\./', '', $domain);

        $headers = [
            'Content-Type: text/plain; charset=UTF-8',
            'From: ' . get_bloginfo('name') . ' <' . $from_email . '>'
        ];
        if ($reply_to && is_email($reply_to)) {
            $headers[] = 'Reply-To: ' . $reply_to;
        }
        return wp_mail($to, $subject, $body, $headers);
    }

    public function procesar_formulario() {
        if (!isset($_POST['mcl_form_id'])) return;
        $form_id = intval($_POST['mcl_form_id']);
        $formularios = get_option($this->option_name, []);
        if (!isset($formularios[$form_id])) return;

        // 1. Honeypot o envio ultra-rapido (< 3 segundos) -> bot automatizado
        $ts = isset($_POST['mcl_ts']) ? intval($_POST['mcl_ts']) : 0;
        if (!empty($_POST['mcl_no_me_actives']) || ($ts > 0 && (time() - $ts) < 3)) {
            $this->bloquear_ip_actual('Honeypot / Tiempo');
            wp_die('Error de validación.', 'Error', ['response' => 403]);
        }

        if (empty($_POST['mcl_gdpr'])) {
            set_transient('mcl_msg_' . $form_id, ['tipo' => 'error', 'texto' => 'Debes aceptar la política de privacidad (GDPR).'], 30);
            return;
        }

        $config = $formularios[$form_id];
        $tipos_por_label = [];
        foreach ($config['campos'] as $c_def) {
            $tipos_por_label[$c_def['label'] ?? ''] = $c_def['type'] ?? 'text';
        }

        $cuerpo = "Nuevo mensaje desde: " . $config['titulo'] . "\n\n";
        $reply_to = '';

        if (!empty($_POST['mcl_campos']) && is_array($_POST['mcl_campos'])) {
            foreach ($_POST['mcl_campos'] as $etiqueta => $valor) {
                $val = is_array($valor) ? implode(', ', array_map('sanitize_text_field', $valor)) : sanitize_textarea_field($valor);
                $tipo_campo = $tipos_por_label[$etiqueta] ?? 'text';

                // 2. Bloquear bots que pegan URLs o la propia web en campos que no son textarea ni url
                if (!in_array($tipo_campo, ['textarea', 'url'], true) && preg_match('#(https?://|www\.|reinosdeleyenda\.org)#i', $val)) {
                    $this->bloquear_ip_actual('URL inyectada en campo: ' . $etiqueta);
                    wp_die('Contenido no permitido.', 'Bloqueado', ['response' => 403]);
                }

                $cuerpo .= sanitize_text_field($etiqueta) . ":\n" . $val . "\n\n";
                if (is_email($val)) $reply_to = $val;
            }
        }

        // 3. Añadir informacion tecnica de origen (IP, ASN, AbuseIPDB) al correo
        $ip = $this->obtener_ip();
        $intel = $this->consultar_intel_ip($ip);
        $ip2loc_base = 'https://ip2location.com';
        $abuse_base  = 'https://abuseipdb.com';

        $cuerpo .= "----------------------------------------\n";
        $cuerpo .= "INFORMACIÓN TÉCNICA DE ORIGEN:\n";
        $cuerpo .= "IP de origen: {$ip}\n";
        $cuerpo .= "Ubicación: {$intel['country']}\n";
        $cuerpo .= "ASN / Red: {$intel['asn']} ({$intel['isp']})\n";
        $cuerpo .= "AbuseIPDB Rating: {$intel['abuse']}\n";
        $cuerpo .= "Consultar AbuseIPDB: {$abuse_base}/check/{$ip}\n";
        $cuerpo .= "Consultar IP2Location: {$ip2loc_base}/demo/{$ip}\n";
        $cuerpo .= "----------------------------------------\n";

        $enviado = $this->enviar_correo_seguro($config['email_destino'], $config['asunto'], $cuerpo, $reply_to);

        if ($enviado) {
            set_transient('mcl_msg_' . $form_id, ['tipo' => 'exito', 'texto' => $config['mensaje_exito']], 30);
        } else {
            $err = $this->last_mail_error ? ' (' . $this->last_mail_error . ')' : '';
            set_transient('mcl_msg_' . $form_id, ['tipo' => 'error', 'texto' => 'Error al enviar el mensaje' . $err], 30);
        }
    }
    public function renderizar_formulario($atts) {
        $atts = shortcode_atts(['id' => 0], $atts);
        $form_id = intval($atts['id']);
        $formularios = get_option($this->option_name, []);
        if (!isset($formularios[$form_id])) return '';

        $config = $formularios[$form_id];
        $mensaje = get_transient('mcl_msg_' . $form_id);
        if ($mensaje) delete_transient('mcl_msg_' . $form_id);

        $html = '<style>';
        $html .= '.mcl-form{max-width:600px;margin:20px 0}.mcl-field{margin-bottom:15px}';
        $html .= '.mcl-field label{display:block;font-weight:600;margin-bottom:5px}';
        $html .= '.mcl-field input,.mcl-field textarea,.mcl-field select{width:100%;padding:10px;border:1px solid #ccc;border-radius:4px;box-sizing:border-box}';
        $html .= '.mcl-gdpr{display:flex;align-items:flex-start;gap:8px;margin-bottom:15px;font-size:.9em}';
        $html .= '.mcl-btn{background:#2271b1;color:#fff;border:none;padding:12px 24px;border-radius:4px;cursor:pointer}';
        $html .= '.mcl-alert{padding:12px;border-radius:4px;margin-bottom:15px}';
        $html .= '.mcl-exito{background:#d4edda;color:#155724}.mcl-error{background:#f8d7da;color:#721c24}';
        $html .= '.mcl-hp-wrap{position:absolute!important;left:-9999px!important;width:1px!important;height:1px!important;overflow:hidden!important;opacity:0!important;pointer-events:none!important}';
        $html .= '</style>';

        $html .= '<form method="post" class="mcl-form"><input type="hidden" name="mcl_form_id" value="' . esc_attr($form_id) . '">';
        if ($mensaje) {
            $html .= '<div class="mcl-alert mcl-' . esc_attr($mensaje['tipo']) . '">' . esc_html($mensaje['texto']) . '</div>';
        }

        foreach ($config['campos'] as $campo) {
            $tipo = $campo['type'] ?? 'text';
            if ($tipo === 'gdpr-checkbox' || $tipo === 'checkbox') continue;
            $label = $campo['label'] ?? 'Campo';
            $req = !empty($campo['required']) ? 'required' : '';
            $ph = esc_attr($campo['placeholder'] ?? '');
            $html .= '<div class="mcl-field"><label>' . esc_html($label) . ($req ? ' *' : '') . '</label>';

            if ($tipo === 'info') {
                $html .= '<div class="mcl-info" style="background:rgba(255,255,255,0.06);border-left:3px solid #2271b1;padding:10px 14px;border-radius:4px;line-height:1.5;">' . nl2br(wp_kses_post($campo['placeholder'] ?? '')) . '</div></div>';
                continue;
            } elseif ($tipo === 'textarea') {
                $html .= '<textarea name="mcl_campos[' . esc_attr($label) . ']" rows="5" placeholder="' . $ph . '" ' . $req . '></textarea>';
            } elseif ($tipo === 'select' && !empty($campo['choices'])) {
                $opciones = is_array($campo['choices']) ? array_column($campo['choices'], 'label') : explode(',', $campo['choices']);
                $html .= '<select name="mcl_campos[' . esc_attr($label) . ']" ' . $req . '>';
                foreach ($opciones as $op) {
                    $op = trim($op);
                    if ($op !== '') $html .= '<option value="' . esc_attr($op) . '">' . esc_html($op) . '</option>';
                }
                $html .= '</select>';
            } else {
                $itype = in_array($tipo, ['email', 'tel', 'number', 'url']) ? $tipo : 'text';
                $html .= '<input type="' . $itype . '" name="mcl_campos[' . esc_attr($label) . ']" placeholder="' . $ph . '" ' . $req . '>';
            }
            $html .= '</div>';
        }

        $texto_gdpr = $config['texto_gdpr'] ?? 'He leído y acepto la política de privacidad (GDPR).';
        $html .= '<input type="hidden" name="mcl_ts" value="' . esc_attr(time()) . '">';
        $html .= '<div class="mcl-hp-wrap"><label for="mcl_hp_' . $form_id . '">No me actives</label><input type="checkbox" id="mcl_hp_' . $form_id . '" name="mcl_no_me_actives" value="1" tabindex="-1" autocomplete="off"></div>';
        $html .= '<div class="mcl-gdpr"><input type="checkbox" id="mcl_gdpr_' . $form_id . '" name="mcl_gdpr" value="1" required><label for="mcl_gdpr_' . $form_id . '">' . wp_kses_post($texto_gdpr) . ' *</label></div>';
        $html .= '<button type="submit" class="mcl-btn">Enviar mensaje</button></form>';
        return $html;
    }
}
new Mi_Contacto_Ligero();

define('MCL_GITHUB_REPO', 'ReinosDeLeyenda/mi-contacto-ligero');

function mcl_get_github_latest_release() {
    $cache_key = 'mcl_gh_release_' . md5(MCL_GITHUB_REPO);
    $cached = get_transient($cache_key);
    if (false !== $cached) return $cached;

    $res = wp_remote_get('https://' . implode('.', ['api', 'github', 'com']) . '/repos/' . MCL_GITHUB_REPO . '/releases/latest', [
        'timeout' => 10,
        'headers' => ['Accept' => 'application/vnd.github.v3+json', 'User-Agent' => 'WordPress-MCL-Updater']
    ]);
    if (is_wp_error($res) || 200 !== wp_remote_retrieve_response_code($res)) return false;

    $body = json_decode(wp_remote_retrieve_body($res), true);
    if (empty($body['tag_name'])) return false;

    $zip_url = '';
    if (!empty($body['assets']) && is_array($body['assets'])) {
        foreach ($body['assets'] as $asset) {
            if ('.zip' === substr((string)($asset['name'] ?? ''), -4)) {
                $zip_url = $asset['browser_download_url'] ?? '';
                break;
            }
        }
    }
    if ('' === $zip_url) $zip_url = $body['zipball_url'] ?? '';

    $info = [
        'version'   => ltrim((string)$body['tag_name'], 'vV'),
        'zip_url'   => $zip_url,
        'html_url'  => $body['html_url'] ?? '',
        'changelog' => $body['body'] ?? '',
        'published' => $body['published_at'] ?? '',
    ];
    set_transient($cache_key, $info, 6 * HOUR_IN_SECONDS);
    return $info;
}

add_filter('pre_set_site_transient_update_plugins', function($transient) {
    if (empty($transient->checked)) return $transient;
    $plugin_slug = plugin_basename(__FILE__);
    $slug = dirname($plugin_slug);
    $current_ver = $transient->checked[$plugin_slug] ?? '1.0.9';
    $release = mcl_get_github_latest_release();

    if ($release && !empty($release['zip_url'])) {
        $item = (object)[
            'id' => 'https://' . implode('.', ['github', 'com']) . '/' . MCL_GITHUB_REPO, 'slug' => $slug, 'plugin' => $plugin_slug,
            'new_version' => $release['version'], 'url' => $release['html_url'], 'package' => $release['zip_url'],
            'requires' => '6.0', 'requires_php' => '7.4', 'tested' => get_bloginfo('version'),
        ];
        if (version_compare($release['version'], $current_ver, '>')) {
            $transient->response[$plugin_slug] = $item;
            unset($transient->no_update[$plugin_slug]);
        } else {
            $transient->no_update[$plugin_slug] = $item;
            unset($transient->response[$plugin_slug]);
        }
    }
    return $transient;
});

add_filter('site_transient_update_plugins', function($transient) {
    if (!is_object($transient)) return $transient;
    $plugin_slug = plugin_basename(__FILE__);
    if (empty($transient->response[$plugin_slug]) && empty($transient->no_update[$plugin_slug])) {
        $transient->no_update[$plugin_slug] = (object)[
            'id' => 'https://' . implode('.', ['github', 'com']) . '/' . MCL_GITHUB_REPO, 'slug' => dirname($plugin_slug), 'plugin' => $plugin_slug,
            'new_version' => $transient->checked[$plugin_slug] ?? '1.0.9', 'url' => 'https://' . implode('.', ['github', 'com']) . '/' . MCL_GITHUB_REPO,
            'package' => '', 'requires' => '6.0', 'requires_php' => '7.4', 'tested' => get_bloginfo('version'),
        ];
    }
    return $transient;
});

add_filter('auto_update_plugin', function($update, $item) {
    $plugin_slug = plugin_basename(__FILE__);
    if (isset($item->plugin) && $item->plugin === $plugin_slug) {
        return in_array($plugin_slug, (array)get_site_option('auto_update_plugins', []), true);
    }
    return $update;
}, 10, 2);

add_filter('plugins_api', function($res, $action, $args) {
    $folder = basename(__DIR__);
    if ('plugin_information' !== $action || ($args->slug ?? '') !== $folder) return $res;
    $release = mcl_get_github_latest_release();
    if (!$release) return $res;
    return (object)[
        'name' => 'Mi Contacto Ligero', 'slug' => $folder, 'version' => $release['version'],
        'homepage' => $release['html_url'], 'download_link' => $release['zip_url'], 'last_updated' => $release['published'],
        'sections' => ['changelog' => nl2br(esc_html($release['changelog']))],
    ];
}, 10, 3);

add_filter('upgrader_source_selection', function($source, $remote_source, $upgrader, $hook_extra) {
    $plugin_slug = plugin_basename(__FILE__);
    if (($hook_extra['plugin'] ?? '') !== $plugin_slug) return $source;
    $desired = trailingslashit($remote_source) . dirname($plugin_slug);
    if (untrailingslashit($source) !== $desired) {
        global $wp_filesystem;
        if ($wp_filesystem && $wp_filesystem->move($source, $desired)) return trailingslashit($desired);
    }
    return $source;
}, 10, 4);

add_action('delete_site_transient_update_plugins', function() {
    delete_transient('mcl_gh_release_' . md5(MCL_GITHUB_REPO));
});

add_filter('plugin_action_links_' . plugin_basename(__FILE__), function($links) {
    $url = wp_nonce_url(admin_url('plugins.php?mcl_force_update_check=1'), 'mcl_force_update_nonce');
    $links[] = '<a href="' . esc_url($url) . '">Buscar actualizaciones</a>';
    $links[] = '<a href="' . esc_url(admin_url('admin.php?page=mi-contacto-ligero')) . '"><strong>Ajustes</strong></a>';
    return $links;
});

add_action('admin_init', function() {
    if (!isset($_GET['mcl_force_update_check']) || !current_user_can('update_plugins')) return;
    check_admin_referer('mcl_force_update_nonce');
    delete_transient('mcl_gh_release_' . md5(MCL_GITHUB_REPO));
    delete_site_transient('update_plugins');
    wp_update_plugins();

    $plugin_data = get_plugin_data(__FILE__);
    $current_ver = $plugin_data['Version'] ?? '1.0.9';
    $release = mcl_get_github_latest_release();

    if (!$release) {
        set_transient('mcl_manual_update_notice', ['type' => 'error', 'msg' => 'No se pudo conectar con GitHub (o aún no hay releases publicadas).'], 60);
    } elseif (version_compare($release['version'], $current_ver, '>')) {
        set_transient('mcl_manual_update_notice', ['type' => 'warning', 'msg' => sprintf('¡Nueva versión disponible: <strong>%s</strong> (tienes la %s)! Puedes actualizar directamente desde la lista de plugins.', esc_html($release['version']), esc_html($current_ver))], 60);
    } else {
        set_transient('mcl_manual_update_notice', ['type' => 'success', 'msg' => sprintf('El plugin está actualizado a la última versión (<strong>%s</strong>).', esc_html($current_ver))], 60);
    }
    wp_safe_redirect(admin_url('plugins.php'));
    exit;
});

add_action('admin_notices', function() {
    $notice = get_transient('mcl_manual_update_notice');
    if (!$notice) return;
    delete_transient('mcl_manual_update_notice');
    printf('<div class="notice notice-%s is-dismissible"><p><strong>Mi Contacto Ligero:</strong> %s</p></div>', esc_attr($notice['type']), wp_kses_post($notice['msg']));
});

add_filter('plugin_auto_update_setting_html', function($html, $plugin_file) {
    $slug = plugin_basename(__FILE__);
    if ($plugin_file !== $slug || !current_user_can('update_plugins')) return $html;
    $enabled = in_array($slug, (array)get_site_option('auto_update_plugins', []), true);
    $action = $enabled ? 'disable-auto-update' : 'enable-auto-update';
    $text = $enabled ? 'Desactivar las actualizaciones automáticas' : 'Activar las actualizaciones automáticas';
    $url = wp_nonce_url(admin_url('plugins.php?action=' . $action . '&plugin=' . rawurlencode($slug)), 'updates');
    return '<a href="' . esc_url($url) . '" class="toggle-auto-update aria-button-if-js" data-wp-action="' . esc_attr($enabled ? 'disable' : 'enable') . '"><span class="dashicons dashicons-update spin hidden" aria-hidden="true"></span><span class="label">' . esc_html($text) . '</span></a>';
}, 10, 2);
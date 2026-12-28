# Manual de cumplimiento de FAHIMOS

## Alcance y resultados

Anota el equipo, fecha, versión, perfil, responsable y permisos de ejecución. Guarda el informe Markdown y JSON de History con acceso restringido. Compara el mismo equipo, perfil y permisos tras aplicar una corrección.

**Full check** incluye sistema, actualizaciones, cuentas, SSH, red, endurecimiento, certificados, copias, registros y Docker. System agrupa sistema, actualizaciones, endurecimiento, copias y registros. Access reúne cuentas y SSH. Network incluye red y certificados. Docker y Malware son perfiles separados. El panel concede 60 segundos por etapa integrada y 600 por motor de malware.

**PASS** cumple la regla observada. **WARN** requiere revisión. **FAIL** identifica una condición adversa. **ERROR** indica un fallo de lectura o ejecución. **SKIP** significa que falta cobertura, permisos o una verificación manual. Algunas fuentes ausentes se omiten, por ejemplo ciertos parámetros del kernel. Revisa también qué equipos y controles esperabas encontrar.

Un equipo con 58 controles correctos y tres omitidos tiene tres comprobaciones pendientes. Usar el porcentaje de controles correctos como certificación daría una conclusión engañosa. Los límites de este manual son criterios operativos de FAHIMOS. El responsable debe justificar el alcance y las obligaciones aplicables.

## Sistema y gráficas

**Inventario.** /etc/os-release identifica el sistema. La carga de un minuto de /proc/loadavg dividida por las CPU genera aviso por encima de 2. El tiempo activo procede de /proc/uptime.

**Memoria y disco.** El uso se redondea al porcentaje entero. Aviso desde 85 %, fallo desde 95 %. RAM utiliza 1 − MemAvailable/MemTotal. Disco utiliza 1 − bloques disponibles/bloques totales. Se revisan una vez por dispositivo ext3, ext4, XFS, Btrfs, ZFS y F2FS. Los montajes inaccesibles pueden quedar fuera.

**Reinicio y reloj.** La presencia de /var/run/reboot-required produce aviso. La marca /run/systemd/timesync/synchronized confirma la sincronización observada. Si falta, comprueba el servicio horario que uses.

**Panel en vivo.** Los dos puntos de cambio de nivel son 50/85 % para CPU, 70/90 % para RAM, 85/95 % para disco y 0,7/1,5 para carga por CPU. El tráfico combinado cambia a activo desde 1 MB/s y a muy intenso desde 50 MB/s. Por ejemplo, 75 % de RAM puede aparecer ocupado en el panel y aprobar el audit.

## Parches

**Ubuntu.** Se lee la caché /var/lib/update-notifier/updates-available. Parches de seguridad reconocidos producen fallo y otras actualizaciones pendientes producen aviso. Un total de cero genera aviso si la fecha de caché es futura o supera siete días. Un formato desconocido puede quedar sin comprobar. La ausencia de desglose de seguridad deja la cantidad indeterminada. Se excluyen ofertas adicionales de ESM.

**Actualización automática.** Se busca Unattended-Upgrade "1" en /etc/apt/apt.conf.d/20auto-upgrades. Si falta el texto o el archivo hay aviso. Comprueba el último trabajo y el resultado del gestor de paquetes.

**Versions & Patches**, en ediciones que lo incluyen, evalúa aparte el inventario de paquetes. Clasifica los parches de seguridad como altos, actualizaciones regulares como bajas y listas con más de siete días o un kernel más reciente pendiente de reinicio como medias. Los cambios de imagen o herramienta detectados se clasifican como bajos. La comprobación remota depende de los registros disponibles.

## Cuentas y SSH

**Cuentas.** /etc/passwd identifica cuentas con shell y UID 0. Un UID 0 adicional a root produce fallo. Más de tres miembros distintos en sudo, wheel o admin de /etc/group generan aviso. Un campo de contraseña vacío en /etc/shadow produce fallo. Sin permiso de lectura se omite.

**SSH.** Se lee la configuración global de sshd y sus Include, con el primer valor encontrado. Se omiten bloques Match. PermitRootLogin yes y PermitEmptyPasswords yes producen fallo. PasswordAuthentication yes, X11Forwarding yes, MaxAuthTries superior a 4 o ausencia de AllowUsers y AllowGroups generan aviso. El puerto se registra como inventario.

**Segundo factor.** Si cada alternativa de AuthenticationMethods combina publickey con password o keyboard-interactive, el estado queda pendiente de verificación. En otro caso hay aviso. Confirma la política efectiva de cada cuenta, PAM y los requisitos de verificación de la llave física.

**Claves.** Se cuentan entradas legibles en authorized_keys de root y de /home. DSA o una línea RSA menor de 300 caracteres generan aviso heurístico. Comprueba el tipo y tamaño real antes de sustituir una clave. Cero entradas legibles deja la comprobación pendiente.

## Red y cortafuegos

**TCP.** Se examinan sockets LISTEN de /proc/net/tcp y tcp6. Un puerto distinto de 22, 80 o 443 en todas las interfaces o en una dirección clasificada como específica genera aviso. Loopback, direcciones privadas y WireGuard reconocido se muestran aparte. Un enlace en varias interfaces puede figurar en varios grupos.

**Exposición.** Una escucha en todas las interfaces requiere revisar reglas activas, NAT, publicación Docker y filtros del proveedor. El resultado local por sí solo deja la accesibilidad desde Internet sin determinar. Tampoco cubre UDP.

**Cortafuegos.** ENABLED=yes en ufw.conf aprueba la comprobación de configuración. UFW desactivado produce fallo. Si falta ese archivo, la presencia de nftables.conf o la ausencia de ambos generan aviso de revisión. Fail2ban se comprueba por la existencia de su socket. Revisa las reglas cargadas y las protecciones efectivas de cada servicio.

## Kernel y registros

**Valores esperados en /proc/sys.** kernel.randomize_va_space = 2, net.ipv4.tcp_syncookies = 1, fs.protected_hardlinks = 1, fs.protected_symlinks = 1, kernel.dmesg_restrict = 1 y net.ipv4.conf.all.accept_redirects = 0. Se espera un valor distinto de 0 en kernel.yama.ptrace_scope, kernel.unprivileged_bpf_disabled y kernel.kptr_restrict. Una desviación legible genera aviso. Revisa la compatibilidad con las cargas antes de modificar parámetros.

**AppArmor.** La marca Y en /sys/module/apparmor/parameters/enabled aprueba el control. Una marca desactivada genera aviso. Una fuente ausente queda pendiente. Revisa qué perfiles están en modo de aplicación.

**Registros.** Se comprueba la presencia del PID de auditd en /run o /var/run y el directorio /var/log/journal. Si faltan generan aviso. Confirma el proceso, las reglas, la retención y que puedes recuperar eventos.

**Lynis.** Se lee report_datetime_end de lynis-report.dat. Más de siete días genera aviso. Ausencia de informe o fecha de finalización deja el control pendiente. Un informe reciente acredita una ejecución. Sus hallazgos se revisan aparte.

## Certificados TLS

**Archivos locales.** Se examinan hasta 30 archivos cert.pem de /etc/letsencrypt/live. Se compara notAfter con la hora UTC. Caducado produce fallo, menos de 21 días completos produce aviso y desde 21 días aprueba. Si la lectura falla hay error.

**Certificado presentado.** El comando observe-tls consulta explícitamente el dominio por el puerto 443 con SNI y valida el nombre y la cadena. El audit lee las observaciones guardadas en evidence/tls. Una validación negativa produce fallo y una conexión fallida produce error. Se aplica el mismo límite de 21 días y una observación favorable de más de 24 horas genera aviso.

Compara los dominios observados con el inventario. Un dominio sin primera observación puede quedar fuera del informe. Comprueba también la renovación automática y el certificado servido tras renovar.

## Copias y archivos

**Trabajo de copia.** Se buscan entradas con backup en crontab, cron.d, cron.daily, cron.weekly y unidades de /etc/systemd/system. Sin coincidencia hay aviso, incluso si hay una herramienta instalada. Verifica fecha, destino y resultado de la copia real.

**Restauración.** restore-test.json registra el resultado de una prueba aislada. Un resultado negativo produce fallo. Un éxito de 36 días completos o más genera aviso. Registra el alcance, la copia utilizada, la duración objetivo y real, la integridad y el próximo ensayo.

**Subidas.** upload-scan.json usa el mismo formato y avisa a partir de ocho días completos. Prueba que se bloquean los archivos rechazados antes de su publicación. Instalar ClamAV por sí solo deja pendiente esta prueba.

Los ficheros de evidencia admiten hasta 4096 bytes y requieren ok booleano y checkedAt con zona horaria. Una fecha futura o formato inválido produce error. Una evidencia ausente se omite. Se usa /var/lib/fahimos/evidence o la carpeta evidence de FAHIMOS si falta el directorio del sistema.

## Docker

**Cobertura.** Se consultan la versión, la lista completa y las inspecciones por el socket local de Docker. La falta de socket o permiso deja el control pendiente. Un error de API o inspección produce error de comprobación.

**Estado.** Reiniciando, dead, OOMKilled, código de salida distinto de cero o unhealthy producen fallo. Un inicio de healthcheck produce aviso. Una parada limpia con política always genera aviso. Las demás paradas limpias se dejan para revisión. Un proceso en marcha puede aprobar sin healthcheck. Comprueba la salud de la aplicación por separado.

**Configuración.** Más de tres reinicios acumulados desde la creación, modo privilegiado o publicación en todas las interfaces en puertos diferentes de 80 y 443 generan avisos. Revisa los registros y el uso previsto antes de reiniciar un servicio.

## Malware

**Rootkit Hunter y chkrootkit.** El perfil Malware ejecuta motores instalados con permisos administrativos. Se usa la configuración local. La salida de advertencia requiere investigación. Inspecciona el diagnóstico original antes de concluir que hay una infección.

**ClamAV.** El alcance recursivo se limita a /tmp y /var/tmp, sin seguir enlaces simbólicos ni cruzar sistemas de archivos. Código 1 significa detección y fallo. Otros códigos distintos de 0 generan error. Revisa la vigencia de firmas, permisos y rutas excluidas.

Cada motor tiene 600 segundos. Ausencia del motor o privilegios insuficientes para los controles de rootkits dejan la comprobación pendiente. El informe conserva resúmenes. El inventario de herramientas del perfil completo se marca como informativo y se omite del veredicto de malware.

Full, System y X Center leen el último resultado diario de cada motor. Sin registro se indica SKIP. Un registro inválido produce ERROR. A las 36 horas, PASS y SKIP pasan a WARN. Las detecciones siguen en FAIL. En Debian o Ubuntu con systemd, un administrador puede ejecutar `sudo sh packaging/install-malware.sh` desde una copia verificada del proyecto. Programa un análisis inicial y otro diario a las 02:45 UTC.

## Hallazgos y revisión

**Security Center.** Los hallazgos integrados clasifican FAIL como alto, WARN como medio y ERROR como bajo. PASS y SKIP no generan hallazgos nuevos. Los motores externos aportan severidades propias. Comprueba la herramienta, versión, activo y cobertura de cada ejecución antes de comparar informes.

**Verificación.** Registra el responsable, la medida adoptada, la evidencia y la fecha. Una persona distinta del autor aprueba el paso a verificación. Para cerrar un hallazgo integrado pendiente de verificación, el mismo control y objetivo deben aprobar en el activo evaluado. Una omisión mantiene la revisión abierta. Conserva la justificación y el vencimiento de cada riesgo aceptado.

**Checklists.** Se toma el peor estado por título de la ejecución completada más reciente que lo contiene entre las últimas 20. Un PASS puede marcar la tarea automáticamente. La decisión manual tiene prioridad. El porcentaje indica tareas marcadas y depende de la cobertura.

## Controles de cumplimiento

**Observaciones automáticas.** INV-01 registra los metadatos del sistema, NET-01 cuenta escuchas TCP IPv4, IAM-01 cuenta UID cero y LOG-01 comprueba el directorio del diario. El estado observado requiere revisión del operador.

**Revisión técnica.** UPD-01 requiere inventario y fechas de parcheo. NET-02 requiere reglas efectivas y excepciones. IAM-02 requiere comprobación del segundo factor por vía de acceso. BK-01 requiere evidencia de una copia reciente. BC-01 requiere una prueba de recuperación con integridad y tiempos. Una recuperación que excede el objetivo registrado impide aprobar el ejercicio.

**Revisión organizativa.** IR-01 documenta el circuito de incidentes y responsables. PR-01 revisa proveedores y tratamiento de datos. SCP-01 delimita la aplicabilidad según la entidad y los servicios.

Controls permite consultar la referencia de cada tarea con N. La asignación a ISO 27001, BSI, GDPR, NIS2 y BSIG es orientativa. Para una revisión formal documenta la versión del marco, el alcance, las exclusiones y la aprobación del responsable.

# Roadmap de mejora — Wazuh Blue Team Lab

**Fecha de revisión:** 2026-12-02  
**Objetivo:** elevar este laboratorio de SOC / Detection Engineering desde pruebas positivas funcionales hasta un portfolio verificable, reproducible y apto para revisión técnica.

> Estados: [x] completado · [ ] pendiente. Se marca un punto como completado solo cuando se cumple su criterio de aceptación. Mantener el README y los informes alineados con las pruebas observadas, sin presentar pruebas pendientes como realizadas.

## P0 — Evidencias y limpieza

- [x] **M01 — Completar evidencia visual LAB-006.**
  - Subir a `evidence/`: `LAB-006-windows-4625.png`, `LAB-006-wazuh-60122.png`, `LAB-006-wazuh-100150.png`, `LAB-006-wazuh-mitre.png`.
  - Comprobar que son capturas reales, legibles, sin secretos ni identificadores innecesarios.
  - Añadir referencias Markdown a cada imagen en [LAB-006](test-cases/LAB-006-failed-logons.md) y verificar que GitHub las renderiza.
  - **Criterio de aceptación:** cuatro imágenes existentes en GitHub, enlaces correctos e informe LAB-006 renderizando las evidencias.
  - **Estado:** cuatro imágenes PNG incorporadas a `evidence/`, vinculadas desde LAB-006 y verificadas por rutas del repositorio. Revisión final de privacidad necesaria antes de publicar el repositorio.

- [x] **M02 — Verificar y documentar limpieza del laboratorio.**
  - LAB-003: verificar ausencia de valores Run/RunOnce de prueba en el perfil donde se crearon y mantener `logall`/`logall_json` desactivados.
  - LAB-005: confirmar eliminación de la tarea `WazuhLab005`.
  - LAB-006: deshabilitar o borrar las cuentas locales `WazuhLab006` y `WazuhLab007` después de la prueba de correlación cruzada.
  - **Comprobaciones 2026-12-01:** `Get-ScheduledTask -TaskName 'WazuhLab005'` no devolvió resultados; `Get-LocalUser` confirma `WazuhLab006` habilitado; en Ubuntu, `/var/ossec/etc/ossec.conf` tiene `logall=no` y `logall_json=no` (líneas 11–12). Una segunda consulta explícita de `HKCU` mediante `GetValueNames()` confirmó **sin valores `WazuhLab003*` en `Run`** y **`RunOnce` inexistente** para la cuenta consultada.
  - **Verificación final 2026-12-02:** tras ejecutar `Disable-LocalUser` sobre ambas cuentas, `Get-LocalUser -Name "WazuhLab006", "WazuhLab007" | Select-Object Name, Enabled` devolvió **`False` en las dos**. Las cuentas se conservaron deshabilitadas, sin borrarlas. Captura de la verificación aportada en el chat y pendiente de subir a `evidence/`. LAB-003 queda verificado para el perfil `HKCU` consultado, sin afirmar una auditoría de todos los perfiles.
  - **Criterio de aceptación:** comandos y resultados documentados; sin cambios persistentes de prueba innecesarios.

## P1 — Calidad técnica

- [ ] **M03 — Completar controles positivos/negativos y correlación.**
  - LAB-001: evaluar falsos positivos de `whoami.exe` y contexto.
  - LAB-002: probar variantes admitidas de PowerShell y controles negativos. **2026-12-02:** control negativo con `powershell.exe -NoProfile -Command 'Write-Output "LAB002-NEGATIVE-20261202"'` ejecutado; Sysmon **Event ID 1** confirmado a **19:00:07** (hora de Windows). La búsqueda en `ossec-alerts-02.json` en UTC 17:58–18:05 no mostró `100121` ni el marcador **entre registros JSON válidos**; se detectó **una línea JSON inválida** en el archivo diario. `awk` sobre la línea 244 (longitud 2.211 caracteres) confirmó **sin marcador** `LAB002-NEGATIVE-20261202` y **sin ID** `100121`; el JSON de esa línea sigue sin analizarse y no equivale a demostrar recepción del evento. **Pendiente** confirmar ingesta en Manager (el archivo de alertas no es archivo completo de telemetría).
  - LAB-003: introducir una modificación de registro fuera de Run/RunOnce, sin alerta 100122.
  - LAB-004: **versión endurecida validada en Manager el 2026-12-03**: actualización del XML a las 09:03:20 UTC, arranque Manager a las 09:05:15 UTC, `analysisd -t` con `Exit status: 0`; nueva alerta positiva `100123`, nivel 6, para `powershell_ise.exe` (Sysmon 3, 192.168.56.10:443/TCP) a las 09:05:55 UTC. En control negativo, Sysmon generó Event ID 3 con imagen `notpowershell.exe`; tras activar temporalmente `logall_json`, el Manager archivó el evento a las **09:29:10 UTC** y una búsqueda por agente `001`, regla `100123` y minuto `09:29` en `alerts.json` devolvió **0 resultados**. La configuración original `logall=no`, `logall_json=no` quedó restaurada, `analysisd -t` sin errores y Manager `active`. **Limpieza completada 2026-12-03:** el ejecutable temporal `notpowershell.exe` se eliminó de Windows y `Test-Path` devolvió **False**. **Pendiente por separado:** verificar en Manager la recepción del control negativo de `curl.exe`.
  - LAB-005: verificar recepción por Manager del evento `schtasks /Query` y ausencia de regla 100124.
  - LAB-006: cuatro fallos en 60 s (**2026-12-01: validado; 4 eventos Windows 4625 + 4 alertas Wazuh 60122 + 0 alertas 100150 dentro del rango relativo comprobado; captura negativa subida y vinculada en el informe**); **cinco fallos entre dos usuarios validados el 2026-12-02 (2+3, cinco alertas 60122, 0 de 100150; evidencia visual Dashboard subida y enlazada)**; **cinco fallos fuera de ventana validados el 2026-12-02 (5 eventos Windows 4625, 5 alertas Wazuh 60122, 0 alertas 100150; evidencia visual Dashboard subida y enlazada)**; **`targetUserName` real verificado el 2026-12-02 en histórico JSON (`WazuhLab006`, Event ID 4625, regla 100150)**.
  - **Criterio de aceptación:** resultados positivos y negativos trazables, con explicaciones de posibles falsos positivos y límites de cobertura.

- [ ] **M04 — Publicar configuración reproducible y saneada.**
  - Añadir configuración mínima de Sysmon que permita reproducir los Event ID 1, 3 y 13 utilizados en los laboratorios.
  - Documentar Wazuh Agent (canales Security y Sysmon), despliegue de reglas y versiones, puertos y validación `wazuh-analysisd -t`.
  - Aclarar los pasos que requieren privilegios y los efectos sobre Windows (registro, tarea programada, cuentas).
  - **Avance 2026-12-02:** añadidos [`config/sysmon-minimal.xml`](config/sysmon-minimal.xml) (IDs 1/3/13 y destino de red del lab), [`config/wazuh-agent-eventchannels.example.xml`](config/wazuh-agent-eventchannels.example.xml) (canales Sysmon y Security 4625), y [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) (VMs, versiones, puertos, prerequisitos, instalación en VM nueva, reglas, verificación, seguridad y limpieza). Los XML son **ejemplos de referencia**, no copias byte a byte del entorno actual.
  - **Comprobación de configuración real (2026-12-02):** PowerShell `Get-Service WazuhSvc` mostró `Running`; `Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational'` mostró `IsEnabled=True` y `RecordCount=4908`; `Select-String` sobre `C:\Program Files (x86)\ossec-agent\ossec.conf` confirmó `<location>Microsoft-Windows-Sysmon/Operational</location>` en la línea 31 y `<location>Security</location>` en la línea 36. **Estas observaciones no prueban por sí solas el contenido de `<log_format>`, la configuración efectiva de filtros de Sysmon ni una reinstalación desde cero.**
  - **Verificación del servicio y filtros Sysmon (2026-12-02):** `Get-CimInstance Win32_Service | Where-Object { $_.Name -like 'Sysmon*' }` mostró `Sysmon` en `Running`, ejecutable `C:\WINDOWS\Sysmon.exe`. La consulta no destructiva `Sysmon.exe -c` confirmó **schema 4.82**, **SHA256**, `ProcessCreate onmatch=exclude`, `NetworkConnect onmatch=include` con `DestinationIp is 192.168.56.10` y `RegistryEvent onmatch=include` con filtros `TargetObject contains \CurrentVersion\Run\` / `\CurrentVersion\RunOnce\`. Coinciden los filtros principales con [`config/sysmon-minimal.xml`](config/sysmon-minimal.xml), **sin afirmar equivalencia byte a byte** ni despliegue nuevo. Los canales y sus `<log_format>` se confirmaron después en una lectura XML del agente; sigue pendiente una instalación limpia.
  - **Verificación del agente (2026-12-02):** lectura XML de `C:\Program Files (x86)\ossec-agent\ossec.conf` en modo solo lectura: `Microsoft-Windows-Sysmon/Operational` y `Security` tienen ambos `log_format=eventchannel`. Sysmon no contiene `<query>` adicional; Security tiene una consulta que **excluye determinados Event ID**, entre ellos `5145`, `5156` y `5447`, **pero no excluye 4625**. El ejemplo publicado inicialmente con `EventID=4625` era más restrictivo que la instalación real y se ha alineado con el filtro de exclusiones observado en pantalla (sin afirmar identidad de todo el archivo `ossec.conf`).
  - **Reglas personalizadas (2026-12-02):** consulta `grep -R -nE` sobre `/var/ossec/etc/rules/` encontró las seis reglas `100120`–`100124` y `100150` en archivos `.xml`: `100120`/`100150` en `local_rules.xml`, `100121` en `lab002_powershell.xml`, `100122` en `lab003_runkeys.xml`, `100123` en `lab004_network.xml` y `100124` en `lab005_scheduled_tasks.xml`. El resultado también incluye `100120` en **`local_rules.xml.bak`**, copia de seguridad que no debe confundirse con otro archivo `.xml` activo. La ejecución de `sudo /var/ossec/bin/wazuh-analysisd -t` mostró únicamente el mensaje informativo `INFO: Rule tree threshold ...` y, en una repetición **el 2026-12-02 a las 17:16:11**, `echo "Exit status: $?"` devolvió **`Exit status: 0`**. La validación de configuración del motor de reglas **queda confirmada en el Manager actual**. No se modificó ni reinició el Manager durante estas comprobaciones.
  - **Estado tras la verificación:** infraestructura Windows/Manager actual contrastada satisfactoriamente; **M04 continúa abierto únicamente por la recreación de la guía en un entorno limpio**.
  - **Pendiente de aceptación:** probar el procedimiento en una VM nueva o confirmar manualmente que la configuración documentada reproduce las seis alertas; una verificación estática de archivos no demuestra la reproducción end-to-end.
  - **Criterio de aceptación:** otro analista puede reconstruir el flujo de telemetría y generar las detecciones en un entorno autorizado sin depender del historial de chat.

- [x] **M05 — Incorporar tests reproducibles de reglas (nivel estático/sintético).**
  - Conservar eventos de prueba ficticios/saneados y resultados esperados por regla.
  - Automatizar validaciones de formato y duplicidad de IDs; investigar un flujo seguro de pruebas con `wazuh-logtest` compatible con la versión instalada.
  - **Avance 2026-12-02:** añadidos [`tests/test_rules.py`](tests/test_rules.py), [`tests/fixtures/synthetic_cases.json`](tests/fixtures/synthetic_cases.json), [`tests/README.md`](tests/README.md) y [workflow GitHub Actions](.github/workflows/validate-detections.yml). Verifican XML, seis IDs únicos, padres/niveles, 24 casos sintéticos con positivos y negativos para LAB-001–005 y seis secuencias de correlación simplificada para LAB-006. Se ejecutan con `python -m unittest discover -s tests -v` (solo stdlib). **No son una ejecución del motor Wazuh ni una comprobación nativa del decodificador/PCRE2**.
  - **Ejecución CI verificada (2026-12-02):** [GitHub Actions run 46932963517](https://github.com/manuelRamote/wazuh-blue-team-lab/actions/runs/46932963517) terminó en **`success`**; el job `static-rule-contracts` y el paso `Run synthetic contract tests` finalizaron correctamente. La batería de 24 casos de reglas de campo y seis escenarios de correlación simplificada es **sintética**; se comprobó su ejecución automatizada, no la interpretación de eventos por el motor Wazuh.
  - **Alcance de cierre:** se cumple el criterio definido en M05 de pruebas ejecutables/documentadas con casos positivos y negativos, extensibles al resto. **Pendiente como mejora de integración:** reproducir un positivo y un negativo con eventos de origen válidos mediante `wazuh-logtest -v`; no se presenta esa prueba como realizada.
  - **Candidato de replay (2026-12-02):** del histórico de alertas del 1/12 se localizaron **dos** entradas de regla `100124`, decodificador `windows_eventchannel`, cada una con `full_log` disponible de **2.722 caracteres**. Se validó que ambos `full_log` son JSON parseable con `providerName=Microsoft-Windows-Sysmon`, `eventID=1` y `commandLine` presente. **Pendiente:** replay nativo. Advertencia: `wazuh-logtest` puede decodificar este JSON como `json`, no `windows_eventchannel`, y no reproducir la cadena de padres; no debe interpretarse erróneamente como fallo de la detección en producción.
  - **Diagnóstico nativo completado (2026-12-02):** el replay del primer `full_log` original con `wazuh-logtest -q -U '100124:8:windows_eventchannel'` devolvió **código 1**. La inspección filtrada de `wazuh-logtest -v` mostró **Phase 2 `name: 'json'`** (dos apariciones), sin `Phase 3` ni ID/nivel de regla. Se confirma la **limitación de replay del EventChannel** en el entorno de pruebas; **no** es fallo de la regla LAB-005 en la ingestión real. [El equipo Wazuh describe este comportamiento](https://github.com/wazuh/wazuh/issues/25510). **No se modificaron reglas base ni servicios**. Queda pendiente como prueba opcional una reproducción nativa en un Manager desechable y aislado; M05 permanece completado solo para alcance estático/sintético.
  - **Criterio de aceptación:** hay pruebas ejecutables/documentadas para al menos una regla con control positivo y negativo, extensibles al resto.

## P2 — Presentación para portfolio

- [x] **M06 — Mejorar README principal y arquitectura.**
  - Tabla-resumen de seis detecciones: datos, regla, ATT&CK, severidad, estado, prueba y enlace.
  - Actualizar diagrama para mostrar **Security 4625** además de los eventos Sysmon.
  - Explicar nivel de madurez: pruebas de laboratorio validadas, no reglas listas para producción.
  - Unificar idioma principal y revisar ortografía, consistencia y nomenclatura.
  - **Avance 2026-12-02:** README reestructurado en inglés con resumen inmediato, matriz de las seis detecciones (fuente, ID, severidad, ATT&CK, validación y enlaces), pruebas negativas destacadas, alcance y limitaciones. Diagrama SVG actualizado con **Sysmon 1/3/13 y Windows Security 4625 como fuentes diferenciadas**. Los 22 enlaces locales únicos del README apuntan a rutas existentes y el SVG pasó una comprobación estructural de etiquetas.
  - **Cierre 2026-12-02:** los **seis informes** usan inglés como idioma principal y ocho secciones uniformes (`Objective`, `Environment and telemetry`, `Detection logic`, `Test procedure`, `Observed results`, `Visual evidence`, `Limitations and next steps`, `Cleanup and evidence handling`). Los textos literales de reglas, salidas y comandos se mantienen en su idioma original para conservar trazabilidad. LAB-006 se tradujo manteniendo las marcas temporales, los campos, los resultados y las nueve capturas. **45 enlaces** y **32 imágenes referenciadas** en los seis informes, sin rutas locales rotas en la comprobación; se comprobó también la estructura de encabezados y el equilibrio básico de delimitadores de código. El usuario revisó positivamente el aspecto general del README y la arquitectura.
  - **Criterio de aceptación:** un visitante entiende el valor del laboratorio en menos de un minuto.

- [x] **M07 — Preparar publicación segura y metadatos de GitHub.**
  - Añadir descripción y topics relevantes; seleccionar licencia conscientemente.
  - Revisar PNG, rutas, IP de laboratorio, nombres y material sensible antes de cambiar visibilidad.
  - Crear un `.gitignore` adecuado para descartar credenciales, logs locales, certificados, archivos de VM y exportaciones crudas.
  - **Avance 2026-12-02:** añadido [`.gitignore`](.gitignore) para credenciales, configuraciones reales de agente, certificados, logs y VMs; se revisaron **23 archivos de texto/fuente actuales** con patrones de secretos y **32 capturas PNG** del directorio `evidence/`. No se observaron credenciales ni datos personales evidentes en el material revisado. Existe la [checklist de publicación](docs/PUBLICATION_CHECKLIST.md).
  - **Auditoría de nombres históricos (2026-12-02):** comprobación local con GitHub Desktop (Git 2.56.1) mediante `git rev-list --objects --all | Select-String` sin coincidencias en patrones de nombres sensibles. **Búsqueda de firmas en diffs históricos (2026-12-02):** `git log --all --name-only -G` con expresiones para encabezados PEM, tokens GitHub habituales y claves AWS `AKIA` no devolvió coincidencias. **Riesgo residual:** esta búsqueda no detecta secretos arbitrarios, versiones previas de PNG ni datos de autor de los commits. Antes de publicar, revisar esos elementos, decidir licencia y añadir descripción/topics; **no se ha cambiado la visibilidad**. El repositorio permanece privado.
  - **Revisión binaria histórica (2026-12-02):** el listado local `git log --all -M --diff-filter=DMR` devolvió cuatro nombres que corresponden a **dos capturas LAB-001** inicialmente añadidas, sustituidas y renombradas. Se revisaron las dos versiones sustituidas y son capturas de laboratorio; **las versiones originales no se pudieron visualizar correctamente**, por lo que queda un riesgo residual no auditado. Los 139 commits revisados usan correo de autor `users.noreply.github.com`. **Aclaración del propietario (2026-12-02):** las imágenes LAB-001 fueron evidencias preparadas para el proyecto y luego renombradas; **no es necesario crear otro repositorio solo por ese cambio de nombre**. Se puede publicar el repositorio actual tras completar metadatos y una decisión informada sobre el pequeño riesgo residual de dos blobs iniciales no visualizables.
  - **Metadatos verificados (2026-12-02):** descripción inglesa sobre seis detecciones, evidencias y tests automáticos, junto con ocho topics especializados, comprobados en GitHub. Se añadió licencia [MIT](LICENSE) con copyright `© 2026 manuelRamote`. **El propietario publicó el repositorio el 2026-12-02; GitHub API verificó `visibility=public` y `private=false`, licencia `MIT`, descripción y ocho topics.**
  - **Criterio de aceptación:** repositorio revisado, sin secretos, metadatos completos y decisión explícita sobre visibilidad pública.

## Registro de progreso

| Fecha | Acción | Estado |
|---|---|---|
| 2026-12-01 | Auditoría de reglas, procedimientos, enlaces y estructura de LAB-001 a LAB-006 | Completada |
| 2026-12-01 | Crear plan de mejoras en GitHub | Completada |
| 2026-12-01 | M01: cuatro capturas en `evidence/` y enlaces visuales añadidos al informe LAB-006 | Completada (revisión final de privacidad pendiente de publicación) |
| 2026-12-01 | M02: `Run` sin valores `WazuhLab003*` y `RunOnce` inexistente en HKCU consultado; tarea LAB-005 ausente; archivado `logall`/`logall_json` desactivado; cuentas retenidas hasta terminar pruebas | Verificaciones parciales entonces, completadas el 2026-12-02 |

| 2026-12-01 | M03/LAB-006: 4 eventos 4625, 4 alertas 60122 y 0 alertas 100150 en la ventana revisada | Control negativo validado; captura subida posteriormente |

| 2026-12-01 | M03/LAB-006: evidencia de ausencia de regla 100150 para cuatro fallos, subida y enlazada | Completada para este control; resto de M03 pendiente |

| 2026-12-02 | M03/LAB-006: verificación histórica del evento 100150 y del campo `data.win.eventdata.targetUserName = WazuhLab006` | Completada para el evento observado; pendiente comprobar aislamiento entre usuarios |

| 2026-12-02 | M03/LAB-006: cinco intentos separados 73–81 s, cinco 4625, cinco 60122 y ninguna 100150 en el histórico UTC revisado | Control negativo temporal validado; evidencia visual subida posteriormente |

| 2026-12-02 | M03/LAB-006: cinco intentos en <60 s repartidos entre WazuhLab006 (2) y WazuhLab007 (3); cinco alertas 60122, cero alertas 100150 | Control negativo multiusuario validado; evidencia visual subida posteriormente |
| 2026-12-02 | M02: ambas cuentas temporales `WazuhLab006` y `WazuhLab007` deshabilitadas y comprobadas con `Get-LocalUser` (`Enabled=False`) | **M02 completado**; captura de limpieza pendiente de subir |
| 2026-12-02 | M03/LAB-006: cuatro capturas de Dashboard para controles temporal y multiusuario (2×60122 con cinco eventos, 2×100150 sin resultados) | **Subidas a `evidence/`, verificadas y enlazadas** en el informe LAB-006 |

| 2026-12-02 | M06: README reorganizado con matriz de seis detecciones y estado preciso; SVG actualizado con Sysmon 1/3/13 y Windows Security 4625; enlaces y etiquetas SVG comprobados | Parcial: pendiente unificar idioma de todos los test cases y revisión visual final |

| 2026-12-02 | M06: seis informes homogeneizados en inglés y ocho secciones comunes; LAB-006 traducido conservando los hallazgos; 45 enlaces y 32 evidencias comprobados sin rutas locales rotas | **M06 completado** |

| 2026-12-02 | M04: creada guía de despliegue con configuración de Sysmon 1/3/13, canales Wazuh Sysmon/Security 4625, despliegue de reglas, versiones, puertos y limpieza | Documentación preparada; **pendiente validación end-to-end de un entorno nuevo** |

| 2026-12-02 | M05: suite Python, 25 casos de condiciones de campo + 6 escenarios simplificados de correlación, GitHub Actions validado (run 46932963517 `success`) | **M05 completado para pruebas estáticas/sintéticas**; `wazuh-logtest` nativo queda como mejora de integración |

| 2026-12-02 | M07: repositorio publicado por su propietario, comprobado por GitHub API (`visibility=public`, licencia MIT, descripción y 8 topics); GitHub Actions conserva ejecuciones correctas | **M07 completado** con límites de la revisión histórica documentados |

| 2026-12-02 | Auditoría automatizada de la versión pública: ejecución manual [46946295513](https://github.com/manuelRamote/wazuh-blue-team-lab/actions/runs/46946295513), `main` en commit `b4e29647ae7b`, resultado `success` | **Tests de CI confirmados** para ese commit; no sustituye validación Wazuh nativa |
| 2026-12-02 | Auditoría técnica del repositorio público: nuevos controles de integridad XML/enlaces/evidencias, barrera de nombres sensibles, ampliación de CI y corrección de coincidencia de nombre en LAB-004 | [Informe QA](docs/QUALITY_ASSURANCE.md); revalidación real realizada el 2026-12-03 |
| 2026-12-03 | M03/LAB-004: regla corregida cargada, positivo Wazuh `100123` y negativo `notpowershell.exe` recibido en Manager sin custom alert en minuto de prueba; archivado temporal revertido | **Completado para el regex corregido y ese control negativo, incluida limpieza Windows**; la ingesta de `curl.exe` sigue pendiente |

> **Siguiente paso:** continuar M03 con controles negativos restantes (incluida la recepción por Manager de `curl.exe` y de LAB-005), y revisar el cierre documental. La limpieza de `notpowershell.exe` ya está verificada. **M04 continúa pendiente de una reconstrucción desde cero en máquinas nuevas**; no se considera validado sin realizarla. M05 tiene suite estática/sintética en CI, y el replay nativo de Windows EventChannel sigue siendo una limitación conocida.

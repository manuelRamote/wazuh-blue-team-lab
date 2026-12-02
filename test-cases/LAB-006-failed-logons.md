# LAB-006 — Correlación de intentos fallidos de inicio de sesión (Windows 4625 + Wazuh)

**Estado:** Detección end-to-end **validada el 2026-12-01**. Se observaron cinco fallos de autenticación controlados y una alerta de correlación personalizada `100150` (nivel 10) en Wazuh Dashboard. También está validado el control negativo de cuatro fallos consecutivos sin correlación (2026-12-01), y se ha contrastado el campo `targetUserName` del evento `100150` en el histórico JSON (2026-12-02). También está validado el control negativo de cinco fallos separados por más de 60 segundos (2026-12-02). El control negativo de mezcla entre dos usuarios se validó el 2026-12-02 (2+3 fallos, cero alertas 100150). La limpieza de ambas cuentas temporales se verificó el 2026-12-02 (`Enabled=False` en las dos). La batería funcional de pruebas del LAB-006 y su documentación visual principal están completadas, incluidas las cuatro capturas de los controles del 2026-12-02. Quedan posibles ajustes adicionales para escenarios productivos y la revisión de privacidad previa a una publicación pública.

## Objetivo

Identificar una posible secuencia de **fuerza bruta** cuando se produzcan varios eventos Windows Security **4625** dentro de una ventana de **60 segundos**. La regla correlaciona alertas previas de Wazuh (`60122`) y utiliza el nombre de usuario de destino como campo de agrupación. Cinco errores de contraseña no prueban por sí solos un ataque malicioso.

Técnica asociada: [MITRE ATT&CK T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/).

## Entorno y fuentes de datos

- Endpoint Windows: `Win11-SOC-LAB` (Windows 11 de laboratorio).
- Fuente: canal **Windows Security**, Event ID `4625` (anomalía de autenticación).
- Wazuh Agent con recolección `<location>Security</location>` y `<log_format>eventchannel</log_format>`.
- Servidor: `SOC-Wazuh-Server`, con Wazuh Manager, Indexer y Dashboard.
- Cuenta local de prueba sin privilegios administrativos: `WazuhLab006`.
- Regla integrada de Wazuh: `60122`, nivel `5`, *Logon Failure - Unknown user or bad password*.
- Regla personalizada: `100150`, nivel `10`, **T1110**.
- A diferencia de los LAB-001–005, este ejercicio usa el **registro Security**, no Sysmon.

## Regla de correlación

[Ver XML de LAB-006](../detections/LAB-006-failed-logon-correlation.xml).

| Propiedad | Valor |
|---|---|
| ID | `100150` |
| Severidad | `10` |
| Regla fuente | `60122` mediante `if_matched_sid` |
| Configuración de frecuencia | `frequency="5"` |
| Ventana temporal | `timeframe="60"` (segundos) |
| Agrupación | `same_field: win.eventdata.targetUserName` |
| ATT&CK | `T1110` — Brute Force |

La regla fue incluida en `/var/ossec/etc/rules/local_rules.xml`. Su activación posterior demuestra que el motor la cargó y que el escenario positivo produjo una correlación. El escenario negativo con dos cuentas diferentes se comprobó el 2026-12-02 y no generó correlación cruzada; esto valida el comportamiento para los datos de este ensayo, pero no sustituye pruebas de otras variantes de identidad.

### Instalación y verificación

Agregar el contenido del XML **una sola vez** al archivo `/var/ossec/etc/rules/local_rules.xml`, conservando las reglas existentes. Antes de reiniciar:

```bash
sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak
sudo grep -R 'id="100150"' /var/ossec/etc/rules/
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
```

**Nota:** la copia de seguridad debe realizarse **antes** de editar. El comando `grep` permite detectar posibles ID duplicados; la prueba de sintaxis debe completarse correctamente antes del reinicio. Si la regla ya existe, no añadirla otra vez.

## Prueba positiva

1. Crear la cuenta local de laboratorio si aún no existe:

   ```powershell
   $password = Read-Host "Contraseña de la cuenta de laboratorio" -AsSecureString
   New-LocalUser -Name "WazuhLab006" -Password $password -Description "Usuario de pruebas para laboratorio Wazuh"
   Get-LocalUser -Name "WazuhLab006"
   ```

2. Desde Windows PowerShell, en un entorno autorizado y aislado, generar cinco intentos con una contraseña **deliberadamente incorrecta** dentro de 60 segundos:

   ```powershell
   1..5 | ForEach-Object {
       Write-Host "Intento fallido $_ de 5"
       $cred = Get-Credential -UserName ".\WazuhLab006" -Message "Prueba de autenticacion fallida $_"
       try {
           Start-Process -FilePath "cmd.exe" -Credential $cred -ErrorAction Stop
       }
       catch {
           Write-Host "Fallo de autenticacion: $($_.Exception.Message)"
       }
   }
   ```

3. Confirmar los eventos locales:

   ```powershell
   Get-WinEvent -FilterHashtable @{
       LogName = 'Security'
       Id = 4625
       StartTime = (Get-Date).AddMinutes(-30)
   } | Where-Object { $_.Message -match 'WazuhLab006' } |
       Select-Object TimeCreated, Id |
       Format-Table -AutoSize
   ```

4. Buscar en **Wazuh Dashboard → Threat Hunting → Events** con ventanas de tiempo que cubran las pruebas:

   ```text
   rule.id: 60122
   ```

   ```text
   rule.id: 100150
   ```

## Resultados observados — 1 de diciembre de 2026

**Validación inicial:** Windows produjo eventos 4625 de contraseña incorrecta (`Status: 0xC000006D`; `Substatus: 0xC000006A`; `Logon Type: 2`), y Wazuh generó una alerta integrada `60122` el **2026-12-01 18:46:12.893**, nivel 5.

**Ronda de cinco intentos previa a la correlación:** cinco alertas adicionales de `60122` aparecieron aproximadamente entre **18:55:04.995** y **18:55:41.666**. El Dashboard mostró **seis alertas** `60122` acumuladas, incluyendo la prueba inicial.

**Tras instalar la regla y repetir la ronda:**

| Señal | Observación |
|---|---|
| Nuevas alertas integradas `60122` | Cuatro a las 19:05:50.075, 19:05:52.583, 19:05:54.000 y 19:05:55.295 |
| Alertas totales `60122` visibles | Nueve, incluidas las cinco previas |
| Alerta personalizada `100150` | **Una**, el **2026-12-01 19:05:55.302** |
| Severidad personalizada | **10** |
| Equipo | `Win11-SOC-LAB` |
| Descripción | `LAB SOC - Posible fuerza bruta: multiples intentos fallidos para el mismo usuario en 60 segundos` |
| Clasificación personalizada | **T1110 — Brute Force** |

El quinto intento es coherente con la activación de la regla de correlación en lugar de producir otra alerta integrada individual en esa ronda. Esta interpretación se basa en los resultados visibles del Dashboard.

## Comprobación del evento histórico y del campo de correlación — 2026-12-02

Se localizó el histórico sin comprimir `/var/ossec/logs/alerts/2026/Dec/ossec-alerts-01.json` y se consultó con `jq` la regla `100150`, extrayendo `data.win.eventdata.targetUserName` y `data.win.system.eventID`. **Salida observada:**

```json
{"timestamp":"2026-12-01T18:05:55.302+0000","agent":"Win11-SOC-LAB","rule_id":"100150","usuario":"WazuhLab006","evento":"4625"}
```

**Conclusión limitada:** se confirma que el evento de correlación almacenado contiene `targetUserName = WazuhLab006`, procede de un evento `4625` y corresponde al agente `Win11-SOC-LAB`. No demuestra por sí solo aislamiento de la correlación entre varias cuentas; este comportamiento se validó posteriormente mediante una prueba negativa específica con dos usuarios (2+3 fallos).

## Control negativo validado — dos usuarios dentro de 60 segundos (2026-12-02)

**Objetivo:** comprobar que la regla `100150`, cuyo `same_field` es `win.eventdata.targetUserName`, no correlaciona entre sí cinco fallos que pertenecen a usuarios distintos.

Se creó la cuenta temporal local no administrativa `WazuhLab007` (comprobada como `Enabled=True`) y se ejecutaron cinco intentos con una contraseña incorrecta, repartidos entre `WazuhLab006` y `WazuhLab007` en la VM Windows 11 de laboratorio. PowerShell mostró intentos a las **17:17:32**, **17:17:34**, **17:17:37**, **17:17:39** y **17:17:41**, respectivamente.

Se verificó en el Manager el histórico `/var/ossec/logs/alerts/2026/Dec/ossec-alerts-02.json` con `jq`, filtrando el agente `Win11-SOC-LAB`, las reglas `60122` y `100150`, y el intervalo UTC `2026-12-02T16:17:20`–`16:19:00`.

| Timestamp UTC (Wazuh) | Rule ID | targetUserName |
|---|---|---|
| 2026-12-02T16:17:31.206+0000 | `60122` | `WazuhLab006` |
| 2026-12-02T16:17:33.217+0000 | `60122` | `WazuhLab007` |
| 2026-12-02T16:17:35.224+0000 | `60122` | `WazuhLab007` |
| 2026-12-02T16:17:37.248+0000 | `60122` | `WazuhLab006` |
| 2026-12-02T16:17:39.268+0000 | `60122` | `WazuhLab007` |

**Resultado:** cinco alertas `60122` (2 de `WazuhLab006` y 3 de `WazuhLab007`) y **ninguna alerta `100150`** en el intervalo examinado. **Control negativo de agrupación por usuario superado** en las condiciones observadas. Además, el Dashboard mostró **5 hits** con `rule.id: 60122` (cinco eventos de 17:17:31 a 17:17:39) y **«No results match your search criteria»** con `rule.id: 100150` en un intervalo **absoluto** desde el **2026-12-02 17:17:00** hasta **17:18:47.695**, que abarca toda la prueba. Las dos capturas de Wazuh Dashboard están **subidas y enlazadas** en el repositorio. La captura de la regla `60122` muestra los cinco eventos, y la de `100150` muestra cero resultados para el intervalo de verificación. Las capturas no muestran por sí solas el campo de usuario; el reparto 2+3 se comprobó en `alerts.json`.

**Evidencia visual — cinco fallos individuales (`60122`):**

![LAB-006 Wazuh Dashboard cinco eventos 60122 repartidos entre dos usuarios](../evidence/LAB-006-cross-user-60122-5-events.png)

**Evidencia visual — ausencia de correlación (`100150`):**

![LAB-006 Wazuh Dashboard sin alerta 100150 en la prueba entre usuarios](../evidence/LAB-006-cross-user-100150-zero-hits.png)

## Control negativo validado — cinco fallos separados por más de 60 segundos (2026-12-02)

**Objetivo:** comprobar que cinco errores de autenticación de un mismo usuario no activan `100150` cuando ninguno de los intentos cae en la misma ventana temporal de 60 segundos que los anteriores.

Se ejecutaron cinco intentos fallidos con `Start-Process -Credential` contra la cuenta local `WazuhLab006`, con intervalos controlados mediante `Start-Sleep -Seconds 75`. La consola Windows mostró los cinco intentos aproximadamente a las **17:08:31**, **17:09:46**, **17:10:59**, **17:12:15** y **17:13:36** (hora española de la VM).

**Verificación Windows Security:** una consulta `Get-WinEvent`, filtrando el evento `4625`, el usuario y el periodo `2026-12-02 17:08–17:15`, devolvió **cinco eventos** a las 17:08:31, 17:09:46, 17:10:59, 17:12:15 y 17:13:36.

**Verificación Wazuh Manager:** se consultó el histórico `/var/ossec/logs/alerts/2026/Dec/ossec-alerts-02.json` con `jq`, filtrando el agente `Win11-SOC-LAB`, el periodo UTC **16:08–16:16**, y las reglas `60122` y `100150`. Se observaron exactamente estas cinco alertas:

| Timestamp UTC (Wazuh) | Rule ID | targetUserName |
|---|---|---|
| 2026-12-02T16:08:33.682+0000 | `60122` | `WazuhLab006` |
| 2026-12-02T16:09:48.806+0000 | `60122` | `WazuhLab006` |
| 2026-12-02T16:11:03.833+0000 | `60122` | `WazuhLab006` |
| 2026-12-02T16:12:18.896+0000 | `60122` | `WazuhLab006` |
| 2026-12-02T16:13:33.885+0000 | `60122` | `WazuhLab006` |

**Resultado:** **5 eventos Windows 4625**, **5 alertas integradas 60122** y **0 alertas de correlación 100150** en el histórico consultado. **Control negativo superado**, dentro de las condiciones y del intervalo de la prueba. Las capturas Windows y Ubuntu fueron proporcionadas durante la ejecución. Además, están **subidas y enlazadas** las dos capturas de Wazuh Dashboard: la de `60122` (5 hits) y la de `100150` (0 resultados). Ambas muestran el intervalo absoluto **2026-12-02 17:08:00–17:14:47.695**, que cubre los cinco intentos.

**Evidencia visual — cinco fallos separados por más de 60 segundos (`60122`):**

![LAB-006 Wazuh Dashboard cinco eventos 60122 separados más de 60 segundos](../evidence/LAB-006-time-window-60122-5-events.png)

**Evidencia visual — ausencia de correlación temporal (`100150`):**

![LAB-006 Wazuh Dashboard sin alerta 100150 durante la prueba de separación temporal](../evidence/LAB-006-time-window-100150-zero-hits.png)

## Control negativo validado — cuatro fallos en menos de 60 segundos

**Fecha:** 2026-12-01. Se ejecutaron cuatro intentos fallidos con `WazuhLab006` mediante `Start-Process -Credential`. En el endpoint se observaron **cuatro eventos Windows Security 4625** entre **19:31:44** y **19:31:47** (hora mostrada por Windows). Wazuh Threat Hunting, sin filtro de regla y en una ventana de 15 minutos, mostró **cuatro alertas 60122 nuevas** asociadas al agente `Win11-SOC-LAB`, a las **19:31:46.291**, **19:31:47.291**, **19:31:47.303** y **19:31:49.052** (hora del Dashboard). Los otros cinco resultados visibles en esa ventana corresponden a instantes anteriores y no forman parte de esta ronda.

**Resultado de correlación:** una consulta adicional en **Threat Hunting → Events** con `rule.id: 100150` y el rango relativo **Last 15 minutes**, realizada poco después de los intentos, mostró **“No results match your search criteria”**. La ventana relativa cubría el ensayo de las 19:31. Por tanto, en esta ejecución se verificaron **4 eventos 4625 + 4 alertas 60122 + 0 alertas 100150**. Es una **prueba negativa observada**, no garantía de ausencia de falsos positivos con otros datos. La captura real del resultado negativo está incorporada en `evidence/` y vinculada a continuación. La búsqueda se realizó con el rango relativo `Last 15 minutes`; para futuras reproducciones se recomienda seleccionar un rango absoluto que cubra la prueba.

**Prueba reproducible:** seleccionar el **1 de diciembre de 2026, 19:31–19:33**, filtrar por `rule.id: 100150` y el agente `Win11-SOC-LAB`, y confirmar que no hay resultados para ese intervalo.

**Evidencia del control negativo — no se activó la regla 100150:**

![LAB-006 control negativo con cuatro fallos y sin alertas de correlacion 100150](../evidence/LAB-006-negative-4-attempts-no-100150.png)

### Evidencias visuales

Las siguientes imágenes corresponden a **capturas reales del laboratorio** (Windows 11 y Wazuh Dashboard) obtenidas durante la validación del **1 de diciembre de 2026**. Las evidencias son de pruebas controladas, no de un ataque real.

**1. Windows Security — eventos 4625 tras los intentos fallidos**

![LAB-006: Eventos Windows Security 4625 para la cuenta de laboratorio](../evidence/LAB-006-windows-4625.png)

**2. Wazuh Threat Hunting — regla integrada 60122, nivel 5**

![LAB-006: Alertas Wazuh 60122 de autenticación fallida](../evidence/LAB-006-wazuh-60122.png)

**3. Wazuh Threat Hunting — activación de la regla de correlación 100150, nivel 10**

![LAB-006: Alerta personalizada Wazuh 100150 de posible fuerza bruta](../evidence/LAB-006-wazuh-100150.png)

**4. Dashboard — nivel de alerta 10 y técnica MITRE ATT&CK T1110 (Brute Force)**

![LAB-006: Panel MITRE ATT&CK T1110 para la regla de correlación](../evidence/LAB-006-wazuh-mitre.png)

**Trazabilidad:** los archivos PNG están versionados en `evidence/` y las condiciones/observaciones técnicas están documentadas en las secciones anteriores. El evento histórico de la alerta `100150` se verificó el 2026-12-02: `targetUserName` es `WazuhLab006` y `eventID` es `4625`. La separación entre dos usuarios se comprobó el 2026-12-02 mediante un control negativo con cinco fallos repartidos (2+3), sin generar regla 100150.

## Interpretación SOC y limitaciones

- La alerta **sugiere** fuerza bruta, pero también puede deberse a errores humanos, scripts con credenciales obsoletas o problemas de sincronización.
- El evento JSON de la correlación confirma `targetUserName = WazuhLab006` para la alerta `100150`, pero **no se han inspeccionado individualmente todos los eventos previos que contribuyeron al umbral**; el escenario con **dos usuarios diferentes** se ensayó sin correlación cruzada; no se ha validado exhaustivamente la separación entre hosts, dominios o variaciones de representación del nombre.
- La agrupación prevista es por nombre de usuario de destino. Sería deseable probar también separación por host, IP de origen y particularidades de las cuentas de dominio.
- La cobertura depende de que Security 4625 se recoja, Wazuh evalúe el evento con 60122 y el Manager tenga la regla personalizada cargada.
- El umbral 5/60 necesita ajustes según tasa normal de errores, exposición del sistema y bloqueos de cuenta.
- Esta prueba no incluye bloqueo automático, Active Response, compromiso de credenciales ni evidencia de acceso exitoso.

## Buenas prácticas y limpieza

Usar solo la máquina de laboratorio. No almacenar contraseñas en archivos ni repositorios. **Tras terminar los controles negativos del 2026-12-02**, deshabilitar las dos cuentas temporales desde PowerShell elevado y verificar su estado:

```powershell
Disable-LocalUser -Name "WazuhLab006"
Disable-LocalUser -Name "WazuhLab007"
Get-LocalUser -Name "WazuhLab006", "WazuhLab007" | Select-Object Name, Enabled
```

**Limpieza verificada (2026-12-02):** se ejecutaron `Disable-LocalUser -Name "WazuhLab006"` y `Disable-LocalUser -Name "WazuhLab007"`. La consulta posterior `Get-LocalUser -Name "WazuhLab006", "WazuhLab007" | Select-Object Name, Enabled` mostró **`Enabled=False` para ambas**. Las cuentas no fueron eliminadas, sino deshabilitadas; la captura real está disponible en la conversación original y queda pendiente su incorporación a `evidence/`.

**Estado comprobado (2026-12-01):** `Get-LocalUser` devolvió `WazuhLab006`, `Enabled=True`, descripción `Usuario de pruebas para laboratorio Wazuh`. Se conservó habilitada durante los controles del punto M03 del [plan de mejora](../ROADMAP.md); también se creó `WazuhLab007`, inicialmente habilitada, para el ensayo cruzado del 2026-12-02. **Cierre confirmado:** ambas cuentas se deshabilitaron el 2026-12-02 y se comprobó su estado `False`.

## Posibles mejoras

1. **Completado (2026-12-01):** prueba negativa de cuatro intentos en 60 segundos (sin alerta 100150).
2. **Completado (2026-12-02):** separación por cuentas: cinco fallos repartidos entre dos usuarios (dos y tres), sin correlación cruzada.
3. **Completado (2026-12-02):** revisión JSON: `data.win.eventdata.targetUserName = WazuhLab006`, marca temporal exacta, agente y Event ID 4625.
4. **Completado (2026-12-02):** cinco fallos separados por más de 60 segundos, cinco eventos 4625, cinco alertas 60122 y ninguna 100150 en el histórico de la franja.
5. **Pendiente:** ajustes y medidas adicionales para reducir falsos positivos.

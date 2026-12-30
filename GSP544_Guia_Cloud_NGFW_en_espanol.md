# GSP544 — Configurar la seguridad empresarial de Cloud NGFW: Challenge Lab

 

> **Aviso:** los valores de proyecto, región, zona y nombres de recursos cambian en cada ejecución del laboratorio. El bloque de preparación los detecta. Comprueba siempre los resultados con la página de tu laboratorio.

## Índice

- [Particularidades del laboratorio](#particularidades-del-laboratorio)
- [Preparación](#preparación)
- [Task 1: endpoint, asociación, TLS y Agent Gateway](#task-1-endpoint-asociación-tls-y-agent-gateway)
- [Task 2: filtrado de URL de salida](#task-2-filtrado-de-url-de-salida)
- [Task 3: WildFire y prevención de amenazas este-oeste](#task-3-wildfire-y-prevención-de-amenazas-este-oeste)
- [Recuperación ante errores](#recuperación-ante-errores)
- [Glosario](#glosario)

---

## Particularidades del laboratorio

1. La asociación del Firewall Endpoint tarda entre **15 y 25 minutos** en construirse. Ejecuta el bloque 1C cuanto antes. Las protecciones de Task 2 y Task 3 no se aplican hasta que la asociación esté en estado `ACTIVE` por lo tanto hay que esperar.
2. El acuerdo de licencia de WildFire (EULA) solo se puede aceptar desde la consola web, en el paso 1A. Hazlo al principio.
3. La región, la zona y los nombres de recursos cambian en cada ejecución. El bloque de preparación los detecta; compara sus resultados con la página del laboratorio.
4. El filtrado de URL añade al final del perfil un filtro implícito que deniega el resto del tráfico. Sin la regla de excepción interna de prioridad 900, el tráfico del worker al servidor queda bloqueado y Task 3 no puede completarse.
5. El segundo punto de control se llama “... & Remediation”. Por eso, la corrección del orden de aplicación —que en la página del laboratorio aparece dentro de Task 3— se realiza aquí en Task 2.
6. El verificador puede tardar en actualizarse. Si una comprobación de resultados falla, espera entre 30 y 60 segundos y vuelve a comprobar, es jodido cuando lo has hecho y te dice que te faltan cosas.
7. La orden normal de `gcloud` para crear la asociación solo admite endpoints de ámbito organización. Como `ngfw-ep` es de ámbito proyecto, el bloque 1C utiliza `curl` para llamar directamente a la API. Los perfiles de seguridad sí se gestionan con `gcloud` indicando la ruta completa `projects/...`.
8. Controla la cuenta atrás de la página del laboratorio, no la duración anunciada de 1 hora y 30 minutos.

---

## Preparación

### Comandos

```bash
gcloud config get-value project > ~/project
gcloud projects describe `cat ~/project` --format='value(projectNumber)' > ~/projnum
gcloud compute instances list --format='value(zone.basename())' | head -1 > ~/zone
cat ~/zone | rev | cut -d- -f2- | rev > ~/region
gcloud compute instances list --format='value(networkInterfaces[0].network.basename())' | head -1 > ~/vpc
gcloud privateca pools list --location=`cat ~/region` --format='value(name.basename())' | head -1 > ~/pool
gcloud privateca roots list --pool=`cat ~/pool` --location=`cat ~/region` --format='value(name.basename())' | head -1 > ~/rootca
gcloud compute networks subnets list --network=`cat ~/vpc` --format='value(name)' | grep -i psc | head -1 > ~/pscsubnet
gcloud compute instances list --format='value(name)' | grep -i worker | head -1 > ~/worker
gcloud compute instances list --format='value(name)' | grep -i -E 'server|repo|artifact' | head -1 > ~/server
head ~/project ~/projnum ~/zone ~/region ~/vpc ~/pool ~/rootca ~/pscsubnet ~/worker ~/server
```

### Qué hace cada comando--- este bloque busca la información del proyecto y de los recursos que ya existen en Google Cloud, y la guarda para usarla más adelante.

- `gcloud config get-value project > ~/project`: obtiene el ID del proyecto activo y lo guarda en `~/project`.
- `gcloud projects describe ... --format='value(projectNumber)' > ~/projnum`: consulta el proyecto y guarda su número numérico. El ID y el número son identificadores diferentes.
- `gcloud compute instances list ... | head -1 > ~/zone`: obtiene la zona de la primera máquina virtual y la guarda.
- `cat ~/zone | rev | cut -d- -f2- | rev > ~/region`: deriva la región a partir de la zona. Por ejemplo, `us-east1-b` pasa a `us-east1`. `rev` invierte el texto y `cut` elimina el último segmento separado por guiones.
- `gcloud compute instances list ...network.basename()...`: obtiene el nombre de la VPC utilizada por la primera VM.
- `gcloud privateca pools list ...`: lista los CA Pools de Certificate Authority Service en la región detectada y guarda el primero.
- `gcloud privateca roots list ...`: lista las CA raíz del pool detectado y guarda la primera.
- `gcloud compute networks subnets list ... | grep -i psc | head -1`: busca una subred cuyo nombre contenga `psc` y guarda la primera coincidencia. PSC significa Private Service Connect.
- `gcloud compute instances list ... | grep -i worker`: busca la VM cuyo nombre contiene `worker`.
- `gcloud compute instances list ... | grep -i -E 'server|repo|artifact'`: busca una VM cuyo nombre contiene `server`, `repo` o `artifact`.
- `head ...`: muestra los diez valores detectados.

Deben aparecer diez valores y ninguno debe estar vacío. Compara `zone`, `region`, `vpc`, `pool`, `rootca` y `pscsubnet` con Task 1; `worker` con la VM de Task 2; y `server` con el servidor interno de artefactos de Task 3.

 

# Task 1: endpoint, asociación, TLS y Agent Gateway

Esta tarea prepara el punto de inspección de tráfico, los certificados de confianza, la política de inspección TLS, la asociación del endpoint a la VPC y la conectividad del Agent Gateway.

## Paso 1A: activar WildFire desde la consola

1. En la consola de Google Cloud, entra en **Network Security > Firewall endpoints**.
2. Selecciona `ngfw-ep` y pulsa **Edit**.
3. Activa **Advanced malware sandbox (WildFire)**.
4. Acepta el acuerdo de licencia (EULA) y guarda.

**Qué se hace:** se habilita la integración con WildFire, servicio que analiza archivos sospechosos. La licencia se acepta desde la consola web, no desde estos comandos.

## Bloque 1B: permisos del CA Pool, Trust Config y política TLS

### Comandos

```bash
cd ~

gcloud services enable networksecurity.googleapis.com networkservices.googleapis.com certificatemanager.googleapis.com privateca.googleapis.com --quiet

gcloud beta services identity create --service=networksecurity.googleapis.com --quiet

gcloud privateca pools add-iam-policy-binding `cat ~/pool` --location=`cat ~/region` \
  --member=serviceAccount:service-`cat ~/projnum`@gcp-sa-networksecurity.iam.gserviceaccount.com \
  --role=roles/privateca.certificateManager --quiet > /dev/null

gcloud privateca pools add-iam-policy-binding `cat ~/pool` --location=`cat ~/region` \
  --member=serviceAccount:service-`cat ~/projnum`@gcp-sa-networksecurity.iam.gserviceaccount.com \
  --role=roles/privateca.auditor --quiet > /dev/null

gcloud privateca roots describe `cat ~/rootca` --pool=`cat ~/pool` --location=`cat ~/region` \
  --format='value(pemCaCertificates[0])' > root.pem

printf 'name: cymbal-trust-config\ntrustStores:\n- trustAnchors:\n  - pemCertificate: |\n' > trust.yaml

sed 's/^/      /' root.pem >> trust.yaml

gcloud certificate-manager trust-configs import cymbal-trust-config \
  --location=`cat ~/region` --source=trust.yaml --quiet

cat > tls.yaml <<'EOF'
name: projects/PROJECT_X/locations/REGION_X/tlsInspectionPolicies/cymbal-tls-policy
caPool: projects/PROJECT_X/locations/REGION_X/caPools/POOL_X
excludePublicCaSet: false
trustConfig: projects/PROJECT_X/locations/REGION_X/trustConfigs/cymbal-trust-config
EOF

sed -i "s|PROJECT_X|`cat ~/project`|g; s|REGION_X|`cat ~/region`|g; s|POOL_X|`cat ~/pool`|g" tls.yaml

gcloud network-security tls-inspection-policies import cymbal-tls-policy \
  --location=`cat ~/region` --source=tls.yaml --quiet

gcloud network-security tls-inspection-policies list --location=`cat ~/region` --format='value(name.basename())'

gcloud privateca pools get-iam-policy `cat ~/pool` --location=`cat ~/region` --format='value(bindings.role)'
```

### Explicación

1. `cd ~`: entra en el directorio personal de Cloud Shell, donde se guardarán los archivos de configuración.
2. `gcloud services enable ...`: habilita las API de Network Security, Network Services, Certificate Manager y Certificate Authority Service. `--quiet` evita confirmaciones interactivas.
3. `gcloud beta services identity create ...`: crea o solicita la identidad de servicio administrada que utiliza Network Security.
4. Primer `add-iam-policy-binding`: concede a la cuenta de servicio de Network Security el rol `roles/privateca.certificateManager` sobre el CA Pool. Este permiso permite las operaciones de gestión de certificados que requiere la integración.
5. Segundo `add-iam-policy-binding`: concede el rol `roles/privateca.auditor`, que permite consultar información de la autoridad certificadora.
6. `privateca roots describe ... > root.pem`: obtiene el certificado público PEM de la CA raíz y lo guarda en `root.pem`. No exporta la clave privada.
7. `printf ... > trust.yaml`: crea la cabecera YAML de una Trust Config llamada `cymbal-trust-config` y declara un almacén de confianza con un ancla.
8. `sed 's/^/      /' root.pem >> trust.yaml`: añade el certificado al YAML con la indentación necesaria.
9. `trust-configs import ...`: importa la Trust Config en la región. Esta configuración declara qué certificado raíz se considera de confianza.
10. `cat > tls.yaml ...`: crea el YAML de la política de inspección TLS. `PROJECT_X`, `REGION_X` y `POOL_X` son marcadores que se sustituyen después.
11. `sed -i ... tls.yaml`: reemplaza esos marcadores por el ID real del proyecto, la región y el nombre del CA Pool.
12. `tls-inspection-policies import ...`: crea la política `cymbal-tls-policy` a partir del YAML.
13. `tls-inspection-policies list`: muestra las políticas TLS de la región para comprobar que aparece `cymbal-tls-policy`.
14. `privateca pools get-iam-policy ...`: muestra los roles IAM del CA Pool. La guía espera ver `roles/privateca.auditor` y `roles/privateca.certificateManager`.

### Significado de los campos TLS

- `name`: nombre completo de la política.
- `caPool`: CA Pool que se utilizará para emitir certificados de inspección.
- `excludePublicCaSet: false`: no excluye el conjunto de autoridades certificadoras públicas.
- `trustConfig`: referencia a la Trust Config que contiene el certificado raíz de confianza.

**Resultado esperado:** aparece `cymbal-tls-policy` y la política IAM muestra los dos roles indicados.

## Bloque 1C: asociación del Firewall Endpoint

Este bloque relaciona la VPC, el endpoint `ngfw-ep` y la política TLS. La guía indica que la construcción puede tardar entre 15 y 25 minutos.

### Comandos

```bash
cd ~

cat > assoc.json <<'EOF'
{"network":"projects/PROJECT_X/global/networks/VPC_X",
 "firewallEndpoint":"projects/PROJECT_X/locations/ZONE_X/firewallEndpoints/ngfw-ep",
 "tlsInspectionPolicy":"projects/PROJECT_X/locations/REGION_X/tlsInspectionPolicies/cymbal-tls-policy"}
EOF

sed -i "s|PROJECT_X|`cat ~/project`|g; s|REGION_X|`cat ~/region`|g; s|ZONE_X|`cat ~/zone`|g; s|VPC_X|`cat ~/vpc`|g" assoc.json

curl -s -X POST -H "Authorization: Bearer `gcloud auth print-access-token`" \
  -H "X-Goog-User-Project: `cat ~/project`" -H "Content-Type: application/json" -d @assoc.json \
  "https://networksecurity.googleapis.com/v1/projects/`cat ~/project`/locations/`cat ~/zone`/firewallEndpointAssociations?firewallEndpointAssociationId=ngfw-assoc"

sleep 10

gcloud network-security firewall-endpoint-associations describe \
  projects/`cat ~/project`/locations/`cat ~/zone`/firewallEndpointAssociations/ngfw-assoc --format='value(state)'
```

### Explicación

- `cat > assoc.json`: crea un JSON con tres referencias: la VPC (`network`), el Firewall Endpoint (`firewallEndpoint`) y la política TLS (`tlsInspectionPolicy`).
- `sed -i ... assoc.json`: sustituye los marcadores por el proyecto, la zona, la región y la VPC reales.
- `curl -s -X POST ...`: llama directamente a la API REST de Network Security para crear la asociación.
  - `-s`: modo silencioso.
  - `-X POST`: método HTTP POST.
  - `Authorization: Bearer ...`: autentica la petición con el token de `gcloud`.
  - `X-Goog-User-Project`: indica el proyecto consumidor de la petición.
  - `Content-Type: application/json`: declara el formato del cuerpo.
  - `-d @assoc.json`: envía el contenido del archivo JSON.
  - `firewallEndpointAssociationId=ngfw-assoc`: solicita que la asociación tenga ese identificador.
- `sleep 10`: espera diez segundos antes de consultar el estado.
- `describe ... --format='value(state)'`: consulta la asociación y muestra solo su estado.

**¿Por qué `curl`?** Según la guía, el comando de `gcloud` solo admite endpoints de ámbito organización para esta operación, mientras que `ngfw-ep` es de ámbito proyecto. Por eso se utiliza la API REST.

**Resultado esperado:** la API devuelve una operación JSON sin error y la consulta muestra `CREATING`. La guía dice que no esperes a que termine; continúa con los siguientes bloques.

## Bloque 1D: Network Attachment y Agent Gateway

### Comandos

```bash
cd ~

gcloud compute network-attachments create agw-psc-subnet --region=`cat ~/region` \
  --subnets=`cat ~/pscsubnet` --connection-preference=ACCEPT_AUTOMATIC --quiet

cat > agw-min.yaml <<'EOF'
name: ai-agent-gw
protocols:
- MCP
googleManaged:
  governedAccessPath: AGENT_TO_ANYWHERE
EOF

cp agw-min.yaml agw-full.yaml

cat >> agw-full.yaml <<'EOF'
networkConfig:
  egress:
    networkAttachment: projects/PROJECT_X/regions/REGION_X/networkAttachments/agw-psc-subnet
EOF

sed -i "s|PROJECT_X|`cat ~/project`|g; s|REGION_X|`cat ~/region`|g" agw-full.yaml

gcloud network-services agent-gateways import ai-agent-gw --location=`cat ~/region` \
  --source=agw-full.yaml --quiet || \
gcloud network-services agent-gateways import ai-agent-gw --location=`cat ~/region` \
  --source=agw-min.yaml --quiet

gcloud compute network-attachments list --format='value(name)'

gcloud network-services agent-gateways list --location=`cat ~/region` --format='value(name.basename())'
```

### Explicación

1. `network-attachments create`: crea el Network Attachment `agw-psc-subnet`.
   - `--region`: región del recurso.
   - `--subnets`: subred que proporciona las direcciones IP para las conexiones PSC.
   - `--connection-preference=ACCEPT_AUTOMATIC`: permite aceptar automáticamente conexiones compatibles.
   - `--quiet`: evita confirmaciones.
2. `cat > agw-min.yaml`: crea la configuración mínima del Agent Gateway:
   - `name`: nombre del gateway.
   - `protocols: - MCP`: indica que utiliza Model Context Protocol.
   - `googleManaged.governedAccessPath: AGENT_TO_ANYWHERE`: define la ruta de acceso gobernada desde el agente hacia destinos externos.
3. `cp agw-min.yaml agw-full.yaml`: copia la configuración mínima para ampliarla.
4. `cat >> agw-full.yaml`: añade la configuración de salida de red y la ruta completa al Network Attachment.
5. `sed -i ...`: sustituye los marcadores de proyecto y región.
6. Primer `agent-gateways import`: intenta importar el gateway con la configuración completa, incluida la salida por el Network Attachment.
7. `||`: operador de la shell; ejecuta el comando siguiente solo si el anterior termina con error.
8. Segundo `agent-gateways import`: si la API rechaza el campo de red, intenta importar la configuración mínima.
9. `network-attachments list`: muestra los Network Attachments existentes.
10. `agent-gateways list`: muestra los Agent Gateways de la región.

**Resultado esperado según la guía:** aparecen `agw-psc-subnet` y `ai-agent-gw`.

> **Nota:** la guía original indica que la primera importación conecta el gateway al Network Attachment y que la segunda crea un gateway básico si la API rechaza ese campo. No debe suponerse que el gateway básico tiene configurada la salida de red: depende de que la API acepte `networkConfig.egress.networkAttachment`.

### Comprobación de Task 1

En Skills Boost, pulsa:

**Check my progress: Verify Project-Scoped NGFW-E Endpoint, Association, TLS Inspection & Agent Gateway**

La guía indica que esta comprobación puede aprobarse mientras la asociación aún está en estado `CREATING`.

---

# Task 2: filtrado de URL de salida en la capa 7

Esta tarea configura una política global de firewall para controlar el tráfico de salida mediante un perfil de filtrado URL y establece el orden de aplicación de las políticas.

## Bloque 2A: política global, perfil URL y grupo de perfiles

### Comandos

```bash
cd ~

gcloud compute network-firewall-policies create cymbal-ngfw-policy --global --quiet

gcloud compute network-firewall-policies associations create --firewall-policy=cymbal-ngfw-policy \
  --network=`cat ~/vpc` --name=cymbal-ngfw-assoc --global-firewall-policy --quiet

cat > url.yaml <<'EOF'
name: projects/PROJECT_X/locations/global/securityProfiles/egress-url-profile
type: URL_FILTERING
urlFilteringProfile:
  urlFilters:
  - filteringAction: ALLOW
    priority: 1000
    urls: ['example.com', 'www.example.com']
  - filteringAction: DENY
    priority: 2000
    urls: ['wikipedia.org', 'www.wikipedia.org', '*.wikipedia.org']
EOF

sed -i "s|PROJECT_X|`cat ~/project`|g" url.yaml

gcloud network-security security-profiles import egress-url-profile --project=`cat ~/project` \
  --location=global --source=url.yaml --quiet || { \
  sed -i 's/URL_FILTERING/url-filtering/' url.yaml; \
  gcloud network-security security-profiles import egress-url-profile --project=`cat ~/project` \
  --location=global --source=url.yaml --quiet; }

gcloud network-security security-profile-groups create egress-url-spg --project=`cat ~/project` \
  --location=global \
  --url-filtering-profile=projects/`cat ~/project`/locations/global/securityProfiles/egress-url-profile

gcloud network-security security-profile-groups list --project=`cat ~/project` --location=global --format='value(name.basename())'
```

### Explicación

1. `network-firewall-policies create ... --global`: crea la política global `cymbal-ngfw-policy`.
2. `network-firewall-policies associations create`: asocia esa política a la VPC guardada en `~/vpc`. `--name` asigna nombre a la asociación y `--global-firewall-policy` indica el tipo de política.
3. `cat > url.yaml`: crea el perfil de filtrado URL `egress-url-profile`.
4. `sed -i ...`: sustituye `PROJECT_X` por el ID real del proyecto.
5. Primer `security-profiles import`: intenta importar el perfil de seguridad en la ubicación global.
6. `|| { ... }`: si falla, ejecuta el bloque alternativo entre llaves.
7. El `sed` del bloque alternativo cambia `URL_FILTERING` por `url-filtering`, probando la grafía alternativa contemplada por la guía.
8. El segundo `security-profiles import`: repite la importación con ese valor alternativo.
9. `security-profile-groups create`: crea `egress-url-spg` y lo vincula con `egress-url-profile`.
10. `security-profile-groups list`: muestra los grupos existentes.

### Qué significa `url.yaml`

- `name`: ruta completa del perfil.
- `type: URL_FILTERING`: tipo de perfil de seguridad.
- `urlFilteringProfile`: bloque de configuración del filtrado URL.
- `filteringAction: ALLOW`: permite los dominios de la lista.
- `priority: 1000`: prioridad de la regla de permiso.
- `filteringAction: DENY`: deniega los dominios de la lista.
- `priority: 2000`: prioridad de la regla de denegación.
- `urls`: dominios a los que se aplica cada acción.
- `*.wikipedia.org`: patrón para subdominios de `wikipedia.org`.

La guía advierte que el perfil incorpora al final una denegación implícita para el resto del tráfico. Por eso, el bloque 2B crea una excepción para el tráfico interno.

**Resultado esperado:** la lista muestra `egress-url-spg`.

## Bloque 2B: reglas de salida y orden de aplicación

### Comandos

```bash
gcloud compute network-firewall-policies rules create 900 --firewall-policy=cymbal-ngfw-policy \
  --global-firewall-policy --direction=EGRESS --action=allow \
  --dest-ip-ranges=10.0.0.0/8 --layer4-configs=all --description=internal-bypass

gcloud compute network-firewall-policies rules create 1000 --firewall-policy=cymbal-ngfw-policy \
  --global-firewall-policy --direction=EGRESS --action=apply_security_profile_group \
  --security-profile-group=//networksecurity.googleapis.com/projects/`cat ~/project`/locations/global/securityProfileGroups/egress-url-spg \
  --dest-ip-ranges=0.0.0.0/0 --layer4-configs=tcp:80,tcp:443 --tls-inspect --enable-logging

gcloud compute networks update `cat ~/vpc` \
  --network-firewall-policy-enforcement-order=BEFORE_CLASSIC_FIREWALL

gcloud compute network-firewall-policies describe cymbal-ngfw-policy --global \
  --format='table(rules.priority,rules.direction,rules.action)'

gcloud compute networks describe `cat ~/vpc` --format='value(networkFirewallPolicyEnforcementOrder)'
```

### Explicación

1. La regla de prioridad `900` permite el tráfico de salida hacia `10.0.0.0/8`, rango privado que incluye destinos internos.
   - `--direction=EGRESS`: tráfico que sale de los recursos.
   - `--action=allow`: permite el tráfico coincidente.
   - `--dest-ip-ranges=10.0.0.0/8`: limita la excepción a ese rango.
   - `--layer4-configs=all`: todos los protocolos y puertos de capa 4.
   - `--description=internal-bypass`: describe la excepción interna.
2. La regla de prioridad `1000` aplica el grupo `egress-url-spg` al tráfico de salida:
   - `--action=apply_security_profile_group`: aplica el grupo de perfiles de seguridad.
   - `--security-profile-group`: referencia el grupo creado en 2A.
   - `--dest-ip-ranges=0.0.0.0/0`: cualquier destino IPv4.
   - `--layer4-configs=tcp:80,tcp:443`: HTTP y HTTPS.
   - `--tls-inspect`: habilita inspección TLS.
   - `--enable-logging`: activa los registros de coincidencias.
3. `compute networks update ... BEFORE_CLASSIC_FIREWALL`: configura la VPC para evaluar las políticas globales de firewall de red antes que las reglas clásicas.
4. `network-firewall-policies describe`: muestra prioridad, dirección y acción de las reglas.
5. `compute networks describe`: consulta el orden de aplicación configurado en la VPC.

**Por qué es necesaria la regla 900:** tiene prioridad anterior a la regla 1000 y permite el tráfico interno antes de que llegue al perfil URL. Así se evita que la denegación implícita del perfil bloquee la comunicación worker-servidor.

**Resultado esperado:** reglas 900 (`allow`) y 1000 (`apply_security_profile_group`), y orden `BEFORE_CLASSIC_FIREWALL`.

## Bloque 2C: esperar a que la asociación esté activa

```bash
gcloud network-security firewall-endpoint-associations describe \
  projects/`cat ~/project`/locations/`cat ~/zone`/firewallEndpointAssociations/ngfw-assoc --format='value(state)'
```

Este comando consulta el estado de `ngfw-assoc` y muestra únicamente `state`. Repítelo cada pocos minutos hasta que aparezca `ACTIVE`. La construcción puede tardar entre 15 y 25 minutos desde el bloque 1C.

Según la guía, los bloques 2D y 3C solo funcionan correctamente cuando la asociación está `ACTIVE`. Antes de ese estado, las pruebas pueden devolver HTTP 200 y no generar registros.

## Bloque 2D: probar el filtrado y consultar los registros

```bash
gcloud compute ssh `cat ~/worker` --zone=`cat ~/zone` --tunnel-through-iap --quiet --command \
  "curl -sk -o /dev/null --max-time 15 -w 'example.com %{http_code}\n' https://example.com; \
   curl -sk -o /dev/null --max-time 15 -w 'wikipedia.org %{http_code}\n' https://wikipedia.org"

sleep 30

gcloud logging read 'logName:"firewall_url_filter"' --freshness=30m --limit=5 \
  --format='table(timestamp,jsonPayload.action,jsonPayload.url)'
```

### Explicación

- `gcloud compute ssh ...`: se conecta a la VM worker por SSH.
- `--zone`: indica la zona de esa VM.
- `--tunnel-through-iap`: usa Identity-Aware Proxy para el túnel SSH.
- `--command`: ejecuta las peticiones desde la VM.
- `curl -sk`: hace una petición HTTPS en modo silencioso y sin validar el certificado.
- `-o /dev/null`: descarta el contenido de la respuesta.
- `--max-time 15`: limita la petición a 15 segundos.
- `-w`: imprime el nombre de dominio y el código HTTP.
- Las dos peticiones prueban `example.com` y `wikipedia.org`.
- `sleep 30`: espera para que se generen registros.
- `gcloud logging read`: busca registros `firewall_url_filter` de los últimos 30 minutos, hasta cinco entradas, y muestra fecha, acción y URL.

**Resultado esperado:** `example.com` devuelve `200`; `wikipedia.org` devuelve `000` si la conexión se bloquea o se interrumpe antes de recibir respuesta HTTP. Deben aparecer registros. Si no aparecen, espera un minuto y repite la consulta.

En Skills Boost, pulsa:

**Check my progress: Verify Layer 7 Egress URL Filtering & Remediation**

---

# Task 3: WildFire y prevención de amenazas este-oeste

El tráfico **este-oeste** es el que circula entre recursos internos de una red. En esta tarea se crean perfiles de prevención de amenazas y WildFire, se etiquetan las VMs y se inspecciona el tráfico del worker al servidor.

## Bloque 3A: perfiles de amenazas y WildFire

### Comandos

```bash
gcloud network-security security-profiles threat-prevention create \
  projects/`cat ~/project`/locations/global/securityProfiles/ew-threat-profile

gcloud network-security security-profiles threat-prevention add-override \
  projects/`cat ~/project`/locations/global/securityProfiles/ew-threat-profile \
  --severities=CRITICAL,HIGH,MEDIUM --action=DENY

gcloud beta network-security security-profiles wildfire-analysis create \
  projects/`cat ~/project`/locations/global/securityProfiles/ew-wildfire-profile

gcloud beta network-security security-profiles wildfire-analysis add-submission-rule \
  projects/`cat ~/project`/locations/global/securityProfiles/ew-wildfire-profile \
  --file-types=ANY_FILE --direction=BOTH

gcloud beta network-security security-profiles wildfire-analysis add-inline-cloud-analysis-rule \
  projects/`cat ~/project`/locations/global/securityProfiles/ew-wildfire-profile \
  --file-types=ANY_FILE --direction=BOTH --action=DENY

gcloud beta network-security security-profiles wildfire-analysis add-override \
  projects/`cat ~/project`/locations/global/securityProfiles/ew-wildfire-profile \
  --wildfire=HTTP,HTTP2,SMTP,SMB,POP3,IMAP,FTP --action=DENY

gcloud network-security security-profile-groups create ai-ew-spg --project=`cat ~/project` \
  --location=global \
  --threat-prevention-profile=projects/`cat ~/project`/locations/global/securityProfiles/ew-threat-profile \
  --wildfire-analysis-profile=projects/`cat ~/project`/locations/global/securityProfiles/ew-wildfire-profile

gcloud network-security security-profile-groups list --project=`cat ~/project` --location=global --format='value(name.basename())'
```

### Explicación

1. `threat-prevention create`: crea el perfil de prevención de amenazas `ew-threat-profile`.
2. `add-override`: añade una regla de sobrescritura para amenazas de severidad `CRITICAL`, `HIGH` y `MEDIUM`; `--action=DENY` establece la denegación.
3. `wildfire-analysis create`: crea el perfil de análisis WildFire `ew-wildfire-profile`.
4. `add-submission-rule`: configura el envío a análisis de cualquier tipo de archivo (`ANY_FILE`) en ambas direcciones (`BOTH`).
5. `add-inline-cloud-analysis-rule`: crea una regla de análisis en línea en la nube para cualquier archivo y ambas direcciones; establece `DENY` como acción.
6. `add-override`: establece la acción `DENY` para los protocolos WildFire enumerados: HTTP, HTTP2, SMTP, SMB, POP3, IMAP y FTP.
7. `security-profile-groups create ai-ew-spg`: crea el grupo `ai-ew-spg` y lo vincula con el perfil de prevención de amenazas y el perfil WildFire.
8. `security-profile-groups list`: muestra los grupos de perfiles de seguridad existentes.

**Resultado esperado:** aparecen `ai-ew-spg` y `egress-url-spg`.

## Bloque 3B: etiquetas seguras y regla este-oeste

### Comandos

```bash
gcloud resource-manager tags keys create ai-role --parent=projects/`cat ~/project` \
  --purpose=GCE_FIREWALL --purpose-data=network=`cat ~/project`/`cat ~/vpc`

gcloud resource-manager tags values create worker --parent=`cat ~/project`/ai-role

gcloud resource-manager tags values create server --parent=`cat ~/project`/ai-role

gcloud compute instances describe `cat ~/worker` --zone=`cat ~/zone` --format='value(id)' > ~/workerid

gcloud compute instances describe `cat ~/server` --zone=`cat ~/zone` --format='value(id)' > ~/serverid

gcloud resource-manager tags bindings create --location=`cat ~/zone` \
  --tag-value=`cat ~/project`/ai-role/worker \
  --parent=//compute.googleapis.com/projects/`cat ~/project`/zones/`cat ~/zone`/instances/`cat ~/workerid`

gcloud resource-manager tags bindings create --location=`cat ~/zone` \
  --tag-value=`cat ~/project`/ai-role/server \
  --parent=//compute.googleapis.com/projects/`cat ~/project`/zones/`cat ~/zone`/instances/`cat ~/serverid`

gcloud compute network-firewall-policies rules create 1100 --firewall-policy=cymbal-ngfw-policy \
  --global-firewall-policy --direction=INGRESS --action=apply_security_profile_group \
  --security-profile-group=//networksecurity.googleapis.com/projects/`cat ~/project`/locations/global/securityProfileGroups/ai-ew-spg \
  --src-secure-tags=`cat ~/project`/ai-role/worker --target-secure-tags=`cat ~/project`/ai-role/server \
  --layer4-configs=tcp:80,tcp:443 --tls-inspect --enable-logging

gcloud compute network-firewall-policies describe cymbal-ngfw-policy --global \
  --format='table(rules.priority,rules.direction,rules.action)'
```

### Explicación

1. `tags keys create ai-role`: crea una clave de etiquetas seguras llamada `ai-role`.
   - `--purpose=GCE_FIREWALL`: indica que se usará para etiquetas de firewall de Compute Engine.
   - `--purpose-data=network=...`: vincula el propósito de la etiqueta a la VPC.
2. `tags values create worker`: crea el valor `worker` dentro de la clave `ai-role`.
3. `tags values create server`: crea el valor `server` dentro de la misma clave.
4. `instances describe ... --format='value(id)' > ~/workerid`: obtiene el ID de la VM worker y lo guarda en un archivo.
5. El siguiente comando obtiene el ID de la VM server y lo guarda en `~/serverid`.
6. Primer `tags bindings create`: asigna la etiqueta segura `worker` a la VM worker.
7. Segundo `tags bindings create`: asigna la etiqueta segura `server` a la VM server.
   - `--location`: zona donde está la instancia.
   - `--tag-value`: etiqueta que se asigna.
   - `--parent`: recurso al que se vincula la etiqueta, identificado por el ID de instancia.
8. `network-firewall-policies rules create 1100`: crea la regla 1100 en la política global.
   - `--direction=INGRESS`: tráfico de entrada al recurso de destino.
   - `--action=apply_security_profile_group`: aplica un grupo de perfiles de seguridad.
   - `--security-profile-group`: referencia `ai-ew-spg`.
   - `--src-secure-tags`: selecciona como origen las instancias con etiqueta `worker`.
   - `--target-secure-tags`: selecciona como destino las instancias con etiqueta `server`.
   - `--layer4-configs=tcp:80,tcp:443`: limita la regla a TCP en los puertos 80 y 443.
   - `--tls-inspect`: habilita inspección TLS.
   - `--enable-logging`: activa los registros de coincidencias.
9. `network-firewall-policies describe`: muestra las prioridades, direcciones y acciones de las reglas.

**Resultado esperado:** la política muestra tres reglas: 900, 1000 y 1100.

## Bloque 3C: probar la inspección y consultar registros

La asociación debe estar en estado `ACTIVE` antes de hacer estas pruebas.

### Comandos

```bash
gcloud compute ssh `cat ~/worker` --zone=`cat ~/zone` --tunnel-through-iap --quiet --command \
  "curl -sk -o /dev/null --max-time 20 -w 'benign %{http_code}\n' https://agent-repo.internal/benign.txt; \
   curl -sk -o /dev/null --max-time 20 -w 'elf %{http_code}\n' https://agent-repo.internal/agent_tool.elf; \
   curl -sk -o /dev/null --max-time 20 -w 'eicar %{http_code}\n' https://agent-repo.internal/eicar.exe; \
   curl -sk -o /dev/null --max-time 20 -w 'eicar %{http_code}\n' https://agent-repo.internal/eicar.exe"

sleep 45

gcloud logging read 'logName:"firewall_threat"' --freshness=30m --limit=5 \
  --format='table(timestamp,jsonPayload.action,jsonPayload.threatDetails.threat)'
```

### Explicación

- `gcloud compute ssh ...`: conecta con la VM worker mediante SSH e IAP.
- La primera petición `curl` solicita `benign.txt`, archivo de prueba benigno.
- La segunda solicita `agent_tool.elf`, un archivo ELF de prueba.
- La tercera y cuarta solicitan `eicar.exe`, archivo de prueba antivirus EICAR.
- En cada `curl`: `-s` activa modo silencioso; `-k` omite la validación del certificado TLS; `-o /dev/null` descarta el cuerpo; `--max-time 20` limita la petición a 20 segundos; `-w` imprime la etiqueta y el código HTTP.
- `sleep 45`: espera 45 segundos para dar tiempo a que se generen registros.
- `gcloud logging read ...`: busca registros `firewall_threat` de los últimos 30 minutos, hasta cinco entradas, y muestra fecha, acción y detalle de amenaza.

**Resultado esperado según la guía:** `benign` devuelve `200`; `eicar` devuelve `000` si la conexión se bloquea, se reinicia o agota el tiempo de espera. Después deben aparecer registros de amenazas. Si la tabla está vacía, espera un minuto y repite la consulta.

En Skills Boost, pulsa:

**Check my progress: Verify Composite WildFire + Threat Prevention East-West Inspection**

---

# Recuperación ante errores

La guía original indica que los bloques se pueden volver a pegar. Un error `already exists` significa que el recurso ya existe; revisa el resultado antes de repetir o cambiar recursos.

## Recuperación A: comprobar qué existe

```bash
gcloud network-security firewall-endpoint-associations describe \
  projects/`cat ~/project`/locations/`cat ~/zone`/firewallEndpointAssociations/ngfw-assoc --format='value(state)'

gcloud network-security tls-inspection-policies list --location=`cat ~/region` --format='value(name.basename())'

gcloud network-security security-profile-groups list --project=`cat ~/project` --location=global --format='value(name.basename())'

gcloud compute network-firewall-policies describe cymbal-ngfw-policy --global \
  --format='table(rules.priority,rules.direction,rules.action)'

gcloud compute networks describe `cat ~/vpc` --format='value(networkFirewallPolicyEnforcementOrder)'
```

### Qué comprueba cada línea

1. Estado de la asociación `ngfw-assoc`.
2. Políticas de inspección TLS de la región.
3. Grupos de perfiles de seguridad globales.
4. Reglas de la política global `cymbal-ngfw-policy`.
5. Orden de aplicación de políticas en la VPC.

La guía espera encontrar `ACTIVE`, `cymbal-tls-policy`, `ai-ew-spg`, `egress-url-spg`, reglas 900, 1000 y 1100, y `BEFORE_CLASSIC_FIREWALL`.

Según lo que falte:

- Sin asociación o con error al consultar el estado: bloque 1C, después de corregir los valores de preparación si fuera necesario.
- Sin `cymbal-tls-policy`: bloque 1B y después bloque 1C.
- Sin `egress-url-spg`, sin regla 900 o 1000, o con orden `AFTER_CLASSIC_FIREWALL`: bloques 2A y 2B.
- Sin `ai-ew-spg` o sin regla 1100: bloques 3A y 3B.

## Recuperación B: asociación atascada o creada con valores incorrectos

Utiliza este procedimiento solo si el estado no es `CREATING` ni `ACTIVE`, o si la asociación se creó antes de terminar el bloque 1B. Reinicia la construcción, que puede tardar entre 15 y 25 minutos.

```bash
curl -s -X DELETE -H "Authorization: Bearer `gcloud auth print-access-token`" \
  -H "X-Goog-User-Project: `cat ~/project`" \
  "https://networksecurity.googleapis.com/v1/projects/`cat ~/project`/locations/`cat ~/zone`/firewallEndpointAssociations/ngfw-assoc"

sleep 60

gcloud network-security firewall-endpoint-associations describe \
  projects/`cat ~/project`/locations/`cat ~/zone`/firewallEndpointAssociations/ngfw-assoc --format='value(state)'
```

- `curl -X DELETE`: envía una petición DELETE a la API REST para borrar la asociación.
- `Authorization: Bearer ...`: autentica la petición con el token de `gcloud`.
- `X-Goog-User-Project`: indica el proyecto consumidor de la petición.
- `sleep 60`: espera un minuto.
- `describe ...`: comprueba si la asociación sigue existiendo.

Repite la última consulta hasta que devuelva `NOT_FOUND`. Cuando ya no exista, vuelve a ejecutar el bloque 1C.

## Recuperación C: las pruebas devuelven resultados incorrectos

- **`wikipedia.org` devuelve 200:** la asociación aún no está `ACTIVE` (bloque 2C) o el orden de aplicación es incorrecto (últimos comandos del bloque 2B).
- **`example.com` devuelve 000:** vuelve a ejecutar el bloque 2A; la importación reescribe el perfil URL.
- **`benign` devuelve 000:** falta la regla 900; vuelve a ejecutar el primer comando del bloque 2B.
- **`eicar` devuelve 200:** la asociación no está activa o las VM no tienen las etiquetas; vuelve a ejecutar el bloque 3B.

---

## Glosario

| Término | Significado |
|---|---|
| VPC | Red privada virtual que agrupa recursos de red en Google Cloud. |
| Subred | Segmento de direcciones IP dentro de una VPC. |
| Firewall Endpoint | Punto de inspección del tráfico de red. |
| Firewall Endpoint Association | Asociación que conecta el endpoint con una red y una política de inspección TLS. |
| CA Pool | Grupo de autoridades certificadoras de Certificate Authority Service. |
| Trust Config | Configuración que define los certificados raíz de confianza. |
| TLS Inspection Policy | Política que define cómo se inspecciona el tráfico TLS. |
| Network Attachment | Recurso que permite conectar servicios mediante Private Service Connect a una subred. |
| Agent Gateway | Puerta de enlace para tráfico de agentes; en este laboratorio utiliza MCP. |
| MCP | Model Context Protocol, protocolo de comunicación para herramientas y contexto de modelos. |
| Security Profile | Perfil que define una protección, como filtrado URL o prevención de amenazas. |
| Security Profile Group | Grupo que reúne perfiles de seguridad para aplicarlos desde una regla de firewall. |
| Global Network Firewall Policy | Política global que contiene reglas de firewall aplicables a una VPC. |
| Secure Tags | Etiquetas seguras que permiten seleccionar recursos en reglas de firewall. |
| EGRESS | Tráfico que sale de un recurso o de una red. |
| INGRESS | Tráfico que entra a un recurso o a una red. |
| Este-oeste | Tráfico interno entre recursos de una red. |
| WildFire | Servicio de análisis de archivos sospechosos. |
| EICAR | Archivo de prueba estándar para comprobar detección antivirus; no es malware real. |
| Cloud Logging | Servicio para consultar registros y eventos de Google Cloud. |
| IAP | Identity-Aware Proxy, mecanismo de acceso a recursos protegidos. |
| PSC | Private Service Connect, mecanismo de conectividad privada entre servicios. |

## Quiz

Este laboratorio no tiene cuestionario final.

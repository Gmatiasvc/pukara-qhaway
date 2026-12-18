#import "@preview/fletcher:0.6.0" as fletcher: diagram, node, edge
#import "../styles/pukara-master.typ": chapter-opener, callout, code-block, diagram-frame

#chapter-opener(
  num: "VIII",
  quechua: "Chaski",
  quechua-meaning: "Mensajería confiable entre nodos distribuidos",
  title: "Sistemas Distribuidos Asíncronos",
  summary: "Aislamiento y autorización en brókers de mensajería como Kafka y RabbitMQ, autenticación e idempotencia temporal en webhooks, análisis de complejidad exponencial en motores de expresiones regulares y defensa estructural frente a agotamiento por descompresión y colisiones de tablas hash.",
  accent: rgb("#9a3412"),
)

== Seguridad en Arquitecturas Orientadas a Eventos

En los sistemas distribuidos contemporáneos, el desacoplamiento temporal entre emisores y receptores ha desplazado el centro de gravedad de la ingeniería de seguridad. Mientras que en un intercambio síncrono HTTP la sesión, el contexto de autenticación y los límites de tiempo viven en una única conexión efímera, una arquitectura orientada a eventos fragmenta la ejecución a través de brókers persistentes, colas de reintento, pasarelas de webhooks y trabajadores en segundo plano. Esta separación incrementa la resiliencia operacional, pero introduce una superficie de ataque asimétrica donde un mensaje mal formado, reenviado fuera de ventana o computacionalmente patológico puede propagarse silenciosamente por múltiples microservicios mucho después de haber atravesado el perímetro inicial.

La analogía andina del _chaski_ ilumina las garantías que un sistema asíncrono debe preservar de extremo a extremo. Cada relevo dependía de tres invariantes: autenticidad del portador para impedir la suplantación de órdenes, integridad del mensaje para detectar alteraciones en tránsito y acotamiento estricto del esfuerzo por tramo para evitar que la red colapsara ante cargas anómalas. En software distribuido, la pérdida de cualquiera de estos invariantes origina fallas en cascada: un productor comprometido que publica en tópicos ajenos, un receptor de webhooks que procesa eventos duplicados por ausencia de bloqueo atómico, un evaluador de expresiones regulares que satura el procesador ante entradas ambiguas o un descompresor en flujo que agota la memoria del trabajador antes de validar cuotas.

Una premisa central de este capítulo es que la asincronía *no* constituye una frontera de confianza implícita. Los registros almacenados en un tópico de Kafka, una cola de RabbitMQ o un cuerpo JSON recibido en un endpoint de webhook deben tratarse con el mismo rigor criptográfico, estructural y algorítmico que una solicitud directa proveniente de una red no confiable. En particular, la defensa frente al agotamiento algorítmico de recursos exige garantías en tiempo y espacio acotados en el peor caso, no únicamente en el caso promedio.

#figure(
  table(
    columns: (1.25fr, 1.4fr, 1.55fr, 1.3fr),
    inset: 6.5pt,
    align: (left, left, left, left),
    stroke: 0.5pt + rgb("#cbd5e1"),
    fill: (_, row) => if row == 0 { rgb("#fcf6f3") } else if calc.odd(row) { rgb("#ffffff") } else { rgb("#f8fafc") },
    table.header(
      [*Dominio*], [*Riesgo Estructural*], [*Invariante Defensivo*], [*Mecanismo Clave*],
    ),
    [Brókers de mensajería],
    [Publicación o lectura lateral entre tópicos y bloqueo por mensajes venenosos],
    [Autorización por identidad y tópico, esquema tipado y aislamiento de fallos],
    [`mTLS` / `SASL`, ACLs por tópico, registro de esquemas y DLQ],
    [Receptores de webhooks],
    [Falsificación de origen y reproducción fuera de ventana temporal],
    [Autenticación sobre bytes crudos, frescura acotada e idempotencia atómica],
    [`HMAC-SHA256`, ventana temporal y `SET NX EX` en Redis],
    [Motores de regex],
    [Retroceso exponencial en autómatas no deterministas ante entradas ambiguas],
    [Evaluación en tiempo lineal acotado independiente de la ambigüedad],
    [Autómatas lineales `RE2` y cuotas de longitud],
    [Descompresión y tablas hash],
    [Expansión desproporcionada de flujos y colisiones cuadráticas en diccionarios],
    [Cuotas estrictas de bytes expandidos y dispersión con clave secreta aleatoria],
    [Lectura por bloques con cuota y `SipHash` con semilla],
  ),
  caption: text(size: 8.5pt, style: "italic", fill: rgb("#475569"))[Resumen comparativo de riesgos estructurales e invariantes defensivos en sistemas distribuidos asíncronos.],
)

#callout(kind: "naranja", title: "Amplificación asíncrona y latencia de falla")[
  En una arquitectura basada en colas con políticas automáticas de reintento, un defecto que consume CPU o memoria en un consumidor genera un efecto multiplicador: cuando el trabajador excede su tiempo de latido (_heartbeat_), el bróker reasigna el mismo mensaje a otro nodo del grupo de consumidores. Sin aislamiento en colas de mensajes fallidos (_dead-letter queues_) ni cotas algorítmicas estrictas, un único evento patológico puede derribar progresivamente a toda la flota de consumidores.
]

== Aislamiento en Brókers de Mensajería

=== Fundamento Teórico

Los brókers de mensajería como Apache Kafka y RabbitMQ operan como planos de datos compartidos entre decenas o cientos de servicios con distintos niveles de privilegio. Un error arquitectónico frecuente consiste en asumir que la pertenencia a la red privada interna otorga confianza uniforme a todos los productores y consumidores conectados al clúster. Bajo el principio de mínimo privilegio, el bróker debe autenticar criptográficamente a cada cliente y aplicar listas de control de acceso (ACLs) granulares por recurso, operación y prefijo de grupo.

La autenticación robusta en el transporte se sustenta en `mTLS` (TLS mutuo con certificados X.509 de vida corta emitidos por una autoridad interna) o en mecanismos `SASL` como `SCRAM-SHA-512` u `OAUTHBEARER` siempre encapsulados sobre TLS 1.3. Una vez establecida la identidad del principal (por ejemplo, `CN=facturacion-producer`), el plano de autorización restringe explícitamente los permisos: un productor solo recibe la operación `Write` sobre sus tópicos declarados, mientras que un consumidor obtiene únicamente `Read` sobre los tópicos asignados y sobre su identificador de grupo (`ConsumerGroup`) específico. En RabbitMQ, la separación equivalente combina _virtual hosts_ (`vhost`) dedicados por dominio funcional con expresiones regulares de permisos `configure`, `write` y `read` sobre intercambios y colas concretas.

Sin embargo, el aislamiento en el bróker es insuficiente si el consumidor confía ciegamente en la carga útil recibida. Un cambio incompatible de contrato, una corrupción accidental o un productor comprometido pueden inyectar un mensaje venenoso (_poison pill_) que provoca excepciones no controladas durante la deserialización o el procesamiento de negocio. Para preservar la disponibilidad del flujo principal, cada consumidor debe imponer dos barreras complementarias: validación estricta contra un esquema tipado (por ejemplo, JSON Schema, Avro o Protobuf con campos obligatorios, rangos numéricos y prohibición de propiedades adicionales) y encaminamiento determinista hacia una cola de mensajes fallidos (_dead-letter queue_, DLQ) enriquecida con metadatos de diagnóstico y cuotas de reintento acotadas. El envío a la DLQ debe desacoplar la confirmación del desplazamiento (_offset commit_) solo después de persistir de forma segura el registro fallido, impidiendo tanto la pérdida silenciosa de eventos como el bloqueo infinito de la partición.

=== Fronteras de Confianza

En el plano de mensajería convergen cuatro fronteras diferenciadas: la frontera de transporte autenticado entre productor y bróker, la frontera de autorización por tópico dentro del bróker, la frontera de validación estructural al ingresar al consumidor y la frontera de cuarentena hacia la DLQ. Ningún evento debe avanzar hacia los efectos secundarios persistentes del dominio sin haber superado verificación de esquema y clasificación de errores transitorios frente a errores permanentes.

#diagram-frame(caption: "Fronteras de autenticación, autorización por tópico, validación de esquema y cuarentena DLQ en un bróker asíncrono.")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.7pt + rgb("#334155"),
    node((0, 0), text(size: 8.2pt)[*Productor*\ Certificado `mTLS`], fill: rgb("#f3f6fb"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8.2pt)[*Bróker Kafka / AMQP*\ ACL `Write` / `Read`\ por tópico y grupo], fill: rgb("#fcf6f3"), stroke: 0.9pt + rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8.2pt)[*Validador de Esquema*\ Contrato tipado y\ límites de tamaño], fill: rgb("#f3f9f5"), stroke: 0.9pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8.2pt)[*Lógica de Dominio*\ Procesamiento\ idempotente], fill: rgb("#f2f8fa"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8.2pt)[*Cola DLQ Aislada*\ Cuarentena con motivo\ y traza sin reenvío ciego], fill: rgb("#fbf4f6"), stroke: 0.9pt + rgb("#881337"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7.4pt)[`SASL`\ / `mTLS`], label-side: top, label-sep: 4pt),    edge((1, 0), (2, 0), "->", label: text(size: 7.4pt)[Evento], label-side: top, label-sep: 4pt),    edge((2, 0), (2, 1), "->", label: text(size: 7.4pt)[Válido], label-side: right, label-sep: 4pt),    edge((2, 0), (1, 1), "->", label: text(size: 7.4pt)[Inválido\ / Exceso], label-side: left, label-sep: 4pt),  )
]

=== Diagnóstico del Defecto

El siguiente antipatrón refleja un consumidor de pagos que omite la verificación del tópico esperado, confía en la estructura arbitraria del diccionario JSON y reintenta indefinidamente cualquier excepción sin distinguir entre un fallo transitorio de base de datos y un error permanente de formato. Ante un registro que carece de campos obligatorios o contiene un tipo inesperado en el monto, el consumidor aborta antes de confirmar el desplazamiento, generando un ciclo infinito de relectura sobre la misma partición.

#code-block(
  ```python
  import json

  def handle_broker_message(consumer, raw_msg, ledger_service):
      # Defecto 1: no verifica el tópico autorizado ni el límite de tamaño
      payload = json.loads(raw_msg.value.decode("utf-8"))

      # Defecto 2: acceso directo sin validación de esquema ni tipos estrictos
      account_id = payload["account_id"]
      amount_cents = payload["amount_cents"]
      currency = payload["currency"]

      # Defecto 3: ante KeyError o TypeError no deriva a DLQ ni confirma offset;
      # el bróker reentrega el mensaje indefinidamente bloqueando la partición.
      ledger_service.apply_credit(account_id, amount_cents, currency)
      consumer.commit(raw_msg)
  ```,
  lang: "python",
  title: "Antipatrón: consumidor sin validación de contrato ni cuarentena DLQ",
)

=== Verificación de Invariantes

La siguiente suite defensiva en `pytest` verifica tres invariantes fundamentales del consumidor: el rechazo inmediato de eventos provenientes de tópicos fuera de la lista permitida, el encaminamiento determinista de mensajes estructuralmente inválidos hacia la cola DLQ sin invocar la lógica financiera, y la confirmación del desplazamiento únicamente tras asegurar la persistencia en la DLQ o en el libro contable.

#code-block(
  ```python
  import json
  import pytest

  class FakeConsumer:
      def __init__(self):
          self.committed = []
      def commit(self, msg):
          self.committed.append(msg.offset)

  class FakeDLQ:
      def __init__(self):
          self.records = []
      def publish(self, topic, record):
          self.records.append((topic, record))

  class FakeLedger:
      def __init__(self):
          self.credits = []
      def apply_credit(self, account_id, amount_cents, currency):
          self.credits.append((account_id, amount_cents, currency))

  class Msg:
      def __init__(self, topic, offset, value):
          self.topic = topic
          self.offset = offset
          self.value = value

  def test_invalid_schema_routes_to_dlq_and_commits_offset():
      consumer, dlq, ledger = FakeConsumer(), FakeDLQ(), FakeLedger()
      bad_payload = json.dumps({"account_id": "ACC-1", "amount_cents": -50}).encode()
      msg = Msg(topic="billing.credits.v1", offset=42, value=bad_payload)

      handle_broker_message(consumer, msg, ledger, dlq)

      assert ledger.credits == []
      assert len(dlq.records) == 1
      assert dlq.records[0][0] == "billing.credits.dlq"
      assert dlq.records[0][1]["reason"] == "schema_violation"
      assert consumer.committed == [42]

  def test_unauthorized_topic_is_rejected_without_processing():
      consumer, dlq, ledger = FakeConsumer(), FakeDLQ(), FakeLedger()
      payload = json.dumps(
          {"account_id": "ACC-1", "amount_cents": 100, "currency": "PEN"}
      ).encode()
      msg = Msg(topic="internal.admin.events", offset=7, value=payload)

      with pytest.raises(PermissionError):
          handle_broker_message(consumer, msg, ledger, dlq)
      assert ledger.credits == []
      assert consumer.committed == []
  ```,
  lang: "python",
  title: "Suite pytest: validación de contrato, lista blanca de tópicos y cuarentena DLQ",
)

=== Remediación

El parche defensivo introduce una verificación explícita del tópico autorizado, un límite de tamaño previo a la decodificación JSON, una validación estricta de tipos y dominios sin campos inesperados, y un bloque de cuarentena hacia la DLQ que garantiza el avance controlado del desplazamiento solo después de persistir el evento descartado.

#code-block(
  ```diff
  +ALLOWED_TOPICS = frozenset({"billing.credits.v1"})
  +ALLOWED_CURRENCIES = frozenset({"PEN", "USD", "EUR"})
  +MAX_EVENT_BYTES = 16_384
  +
  +def validate_credit_event(payload):
  +    expected_keys = {"account_id", "amount_cents", "currency"}
  +    if not isinstance(payload, dict) or set(payload.keys()) != expected_keys:
  +        raise ValueError("schema_violation")
  +    if not isinstance(payload["account_id"], str) or not payload["account_id"]:
  +        raise ValueError("schema_violation")
  +    amount = payload["amount_cents"]
  +    if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
  +        raise ValueError("schema_violation")
  +    if payload["currency"] not in ALLOWED_CURRENCIES:
  +        raise ValueError("schema_violation")
  +
  -def handle_broker_message(consumer, raw_msg, ledger_service):
  -    payload = json.loads(raw_msg.value.decode("utf-8"))
  -    account_id = payload["account_id"]
  -    amount_cents = payload["amount_cents"]
  -    currency = payload["currency"]
  -    ledger_service.apply_credit(account_id, amount_cents, currency)
  -    consumer.commit(raw_msg)
  +def handle_broker_message(consumer, raw_msg, ledger_service, dlq_producer):
  +    if raw_msg.topic not in ALLOWED_TOPICS:
  +        raise PermissionError(f"Tópico no autorizado: {raw_msg.topic}")
  +    if len(raw_msg.value) > MAX_EVENT_BYTES:
  +        dlq_producer.publish("billing.credits.dlq", {
  +            "offset": raw_msg.offset, "reason": "payload_too_large"
  +        })
  +        consumer.commit(raw_msg)
  +        return
  +    try:
  +        payload = json.loads(raw_msg.value.decode("utf-8"))
  +        validate_credit_event(payload)
  +    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
  +        dlq_producer.publish("billing.credits.dlq", {
  +            "offset": raw_msg.offset, "reason": str(exc)
  +        })
  +        consumer.commit(raw_msg)
  +        return
  +    ledger_service.apply_credit(
  +        payload["account_id"], payload["amount_cents"], payload["currency"]
  +    )
  +    consumer.commit(raw_msg)
  ```,
  lang: "diff",
  title: "Parche defensivo: autorización de tópico, validación estricta y aislamiento DLQ",
)

#callout(kind: "verde", title: "Disciplina operativa sobre las colas DLQ")[
  Una cola DLQ nunca debe reconectarse automáticamente al tópico principal mediante un bucle de reenvío ciego. Los eventos en cuarentena requieren inspección auditada, corrección de esquema o transformación controlada antes de cualquier reprocesamiento manual; además, deben heredar permisos de lectura restringidos porque suelen contener datos sensibles de negocio en su estado original.
]

== Integridad Temporal en Webhooks

=== Fundamento Teórico

Los webhooks invierten el flujo clásico de consulta cliente-servidor: un proveedor externo invoca un endpoint HTTP público del receptor cada vez que ocurre un evento de negocio, como la liquidación de un pago o el cambio de estado de un envío. Dado que el endpoint suele exponerse a Internet y no mantiene una sesión de usuario interactiva, la autenticidad del origen y la protección contra reproducción dependen íntegramente de controles criptográficos y temporales verificados en cada solicitud entrante.

La primera garantía es la autenticación del mensaje mediante `HMAC-SHA256` calculado con una clave secreta compartida (preferiblemente rotada con soporte para múltiples claves activas durante ventanas de transición). Un detalle crítico de implementación es que el código de autenticación debe calcularse sobre la concatenación canónica de la marca temporal y la secuencia exacta de *bytes crudos* del cuerpo HTTP, antes de cualquier decodificación JSON. Reconstruir el JSON en memoria y volverlo a serializar altera espacios, orden de claves o escapes Unicode, rompiendo la equivalencia criptográfica o abriendo brechas de discrepancia entre el verificador y el procesador. Asimismo, la comparación entre la firma recibida y la firma esperada debe ejecutarse con una función en tiempo constante como `hmac.compare_digest`, eliminando fugas laterales de temporización.

Sin embargo, una firma `HMAC-SHA256` válida por sí sola no impide que un observador o una red intermedia reproduzca legítimamente la misma solicitud minutos u horas después. Para neutralizar ataques de repetición (_replay_), se requiere vincular tres controles complementarios: inclusión de la marca temporal `X-Webhook-Timestamp` dentro del texto firmado, verificación de frescura dentro de una ventana estricta $|t_"now" - t_"hdr"| <= Delta_"max"$ (habitualmente $300$ segundos) y registro atómico de un identificador único de entrega (`X-Webhook-Id` o el propio resumen de la firma) en un almacén de baja latencia como Redis mediante el comando `SET <clave> 1 NX EX <ttl>`. La atomicidad de `NX` (_set if not exists_) evita condiciones de carrera cuando dos entregas duplicadas llegan en el mismo milisegundo, mientras que la expiración `EX` debe ser estrictamente mayor o igual que la ventana de tolerancia temporal $2 dot Delta_"max"$ para que un evento expirado en Redis ya resulte rechazado por la verificación de frescura.

=== Fronteras de Confianza

El receptor de webhooks establece una cadena secuencial de validación en tres etapas antes de despachar trabajo hacia la cola interna: verificación de ventana temporal y firma sobre bytes crudos, adquisición atómica del cerrojo de idempotencia en Redis y, solo tras superar ambos filtros, decodificación estructurada del evento para el trabajador asíncrono.

#diagram-frame(caption: "Cadena defensiva de recepción de webhooks: validación HMAC sobre bytes crudos, ventana temporal y bloqueo atómico en Redis.")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.7pt + rgb("#334155"),
    node((0, 0), text(size: 8.2pt)[*Emisor Externo*\ `X-Webhook-Id`\ `X-Webhook-Timestamp`\ `X-Webhook-Signature`], fill: rgb("#f2f8fa"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8.2pt)[*Pasarela Webhook*\ Ventana $|Delta t| <= 300 "s"$\ `HMAC-SHA256` crudo\ `compare_digest`], fill: rgb("#fcf6f3"), stroke: 0.9pt + rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8.2pt)[*Redis Idempotencia*\ `SET key 1 NX EX 600`\ Bloqueo atómico], fill: rgb("#f3f9f5"), stroke: 0.9pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8.2pt)[*Cola Interna*\ Despacho seguro\ de evento único], fill: rgb("#f3f6fb"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8.2pt)[*Rechazo 401 / 409*\ Firma inválida, fuera\ de ventana o duplicado], fill: rgb("#fbf4f6"), stroke: 0.9pt + rgb("#881337"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7.4pt)[POST crudo], label-side: top, label-sep: 4pt),    edge((1, 0), (2, 0), "->", label: text(size: 7.4pt)[Firma\ válida], label-side: top, label-sep: 4pt),    edge((2, 0), (2, 1), "->", label: text(size: 7.4pt)[`OK` único], label-side: right, label-sep: 4pt),    edge((1, 0), (1, 1), "->", label: text(size: 7.4pt)[Fallo], label-side: right, label-sep: 4pt),    edge((2, 0), (1, 1), "->", label: text(size: 7.4pt)[`nil` replay], label-side: right, label-sep: 4pt),  )
]

=== Diagnóstico del Defecto

El antipatrón siguiente ilustra cuatro fallas recurrentes en implementaciones reales de webhooks: recalcular el HMAC tras decodificar y re-serializar el JSON en lugar de autenticar los bytes originales, comparar firmas con el operador estándar `!=`, omitir el control de antigüedad de la marca temporal y comprobar duplicados mediante una lectura `exists` seguida de una escritura separada `set`, lo que abre una ventana de carrera concurrente.

#code-block(
  ```python
  import hashlib
  import hmac
  import json

  def process_webhook(headers, raw_body, secret, redis_client, enqueue):
      data = json.loads(raw_body.decode("utf-8"))
      # Defecto 1: firma verificada sobre JSON re-serializado, no sobre bytes crudos
      reserialized = json.dumps(data).encode("utf-8")
      expected = hmac.new(secret, reserialized, hashlib.sha256).hexdigest()

      # Defecto 2: comparación vulnerable a temporización y sin marca temporal
      if headers.get("X-Webhook-Signature") != expected:
          return 401

      event_id = headers.get("X-Webhook-Id", "")
      # Defecto 3: patrón no atómico check-then-set susceptible a concurrencia
      if redis_client.exists(f"wh:{event_id}"):
          return 409
      redis_client.set(f"wh:{event_id}", "1")

      enqueue(data)
      return 202
  ```,
  lang: "python",
  title: "Antipatrón: verificación de webhook sobre JSON re-serializado y bloqueo no atómico",
)

=== Verificación de Invariantes

La suite `pytest` valida cuatro propiedades defensivas: aceptación única de un evento firmado correctamente sobre el cuerpo crudo, rechazo con código `409` ante un reenvío idéntico gracias al cerrojo atómico `NX`, rechazo con código `401` ante marcas temporales fuera de la ventana permitida y preservación de la verificación exacta sobre los bytes sin alterar.

#code-block(
  ```python
  import hashlib
  import hmac

  class FakeRedis:
      def __init__(self):
          self.store = {}
      def set(self, key, value, nx=False, ex=None):
          if nx and key in self.store:
              return False
          self.store[key] = (value, ex)
          return True

  def sign_payload(secret, timestamp, raw_body):
      msg = f"{timestamp}.".encode("ascii") + raw_body
      return hmac.new(secret, msg, hashlib.sha256).hexdigest()

  def test_valid_webhook_accepted_once_and_replay_blocked():
      secret, redis_client, queued = b"k-webhook-prod", FakeRedis(), []
      raw_body = b'{"order_id": "ORD-9",  "status": "paid"}'
      ts = 1_700_000_100
      headers = {
          "X-Webhook-Id": "evt_101",
          "X-Webhook-Timestamp": str(ts),
          "X-Webhook-Signature": sign_payload(secret, ts, raw_body),
      }

      status_first = process_webhook(
          headers, raw_body, secret, redis_client, queued.append, now_ts=ts + 10
      )
      status_replay = process_webhook(
          headers, raw_body, secret, redis_client, queued.append, now_ts=ts + 12
      )

      assert status_first == 202
      assert status_replay == 409
      assert len(queued) == 1

  def test_expired_timestamp_is_rejected_before_redis():
      secret, redis_client, queued = b"k-webhook-prod", FakeRedis(), []
      raw_body = b'{"order_id": "ORD-10"}'
      ts = 1_700_000_000
      headers = {
          "X-Webhook-Id": "evt_102",
          "X-Webhook-Timestamp": str(ts),
          "X-Webhook-Signature": sign_payload(secret, ts, raw_body),
      }

      status = process_webhook(
          headers, raw_body, secret, redis_client, queued.append, now_ts=ts + 450
      )
      assert status == 401
      assert redis_client.store == {}
  ```,
  lang: "python",
  title: "Suite pytest: firma sobre bytes crudos, ventana temporal y bloqueo atómico NX",
)

=== Remediación

El parche sustituye la verificación frágil por el cálculo de `HMAC-SHA256` sobre la cadena canónica `timestamp || "." || raw_body`, exige frescura en una ventana acotada de $300$ segundos, emplea comparación en tiempo constante y reserva el identificador del evento en Redis con una única operación atómica `SET ... NX EX` cuyo TTL duplica la tolerancia temporal.

#code-block(
  ```diff
  +import time
  +
  +MAX_CLOCK_SKEW_SECS = 300
  +REPLAY_TTL_SECS = 2 * MAX_CLOCK_SKEW_SECS
  +
  -def process_webhook(headers, raw_body, secret, redis_client, enqueue):
  -    data = json.loads(raw_body.decode("utf-8"))
  -    reserialized = json.dumps(data).encode("utf-8")
  -    expected = hmac.new(secret, reserialized, hashlib.sha256).hexdigest()
  -    if headers.get("X-Webhook-Signature") != expected:
  -        return 401
  -    event_id = headers.get("X-Webhook-Id", "")
  -    if redis_client.exists(f"wh:{event_id}"):
  -        return 409
  -    redis_client.set(f"wh:{event_id}", "1")
  -    enqueue(data)
  -    return 202
  +def process_webhook(
  +    headers, raw_body, secret, redis_client, enqueue, now_ts=None
  +):
  +    now = int(time.time()) if now_ts is None else int(now_ts)
  +    try:
  +        ts = int(headers.get("X-Webhook-Timestamp", ""))
  +    except ValueError:
  +        return 401
  +    if abs(now - ts) > MAX_CLOCK_SKEW_SECS:
  +        return 401
  +    signed_bytes = f"{ts}.".encode("ascii") + raw_body
  +    expected = hmac.new(secret, signed_bytes, hashlib.sha256).hexdigest()
  +    provided = headers.get("X-Webhook-Signature", "")
  +    if not hmac.compare_digest(provided, expected):
  +        return 401
  +    event_id = headers.get("X-Webhook-Id", "").strip()
  +    if not event_id:
  +        return 400
  +    acquired = redis_client.set(
  +        f"wh:{event_id}", "1", nx=True, ex=REPLAY_TTL_SECS
  +    )
  +    if not acquired:
  +        return 409
  +    enqueue(json.loads(raw_body.decode("utf-8")))
  +    return 202
  ```,
  lang: "diff",
  title: "Parche defensivo: HMAC sobre cuerpo binario, ventana temporal y Redis SET NX EX",
)

#callout(kind: "cian", title: "Relación obligatoria entre TTL de Redis y ventana de tolerancia")[
  La clave de idempotencia en Redis debe persistir al menos durante el intervalo completo en que una marca temporal se considera aceptable, es decir, $"TTL" >= 2 dot Delta_"max"$ (considerando desfase de reloj hacia el pasado y hacia el futuro). Si el TTL expirase antes que la ventana temporal, una solicitud previamente procesada volvería a ser aceptada durante el tramo residual. Además, si falla el encolado interno tras adquirir la clave, conviene eliminar la reserva o manejar el reintento mediante persistencia transaccional (_outbox_).
]

== Complejidad Exponencial en Expresiones Regulares

=== Fundamento Teórico

Los consumidores de mensajería y las pasarelas de eventos recurren de forma intensiva a expresiones regulares para validar encabezados, enrutar claves de tópico, filtrar direcciones de correo o extraer metadatos de auditoría. Aunque las expresiones regulares formales definen exactamente los lenguajes regulares reconocibles en tiempo lineal, la mayoría de los motores integrados en bibliotecas estándar (como `re` en Python, `RegExp` en JavaScript o PCRE) se implementan mediante autómatas finitos no deterministas (NFA) con búsqueda en profundidad y retroceso (_backtracking_). Este diseño facilita extensiones no regulares como las referencias inversas (_backreferences_), pero sacrifica la cota polinomial en el peor caso.

Cuando un patrón contiene cuantificadores anidados (por ejemplo, `(a+)+`) o alternaciones solapadas bajo repetición (como `(a|aa)+`), una misma subcadena puede descomponerse de múltiples maneras equivalentes. Si el sufijo final del patrón no coincide con la entrada, el motor con retroceso intenta exhaustivamente cada partición alternativa antes de reportar el rechazo. En un sistema asíncrono donde un trabajador de cola comparte el bucle de eventos o un grupo acotado de hilos, un único mensaje con una cadena ambigua basta para monopolizar el procesador, provocar el vencimiento del _heartbeat_ ante el bróker y desencadenar reentregas repetitivas sobre otros nodos.

La alternativa estructural consiste en emplear motores basados en la simulación de conjuntos de estados de Thompson o en autómatas finitos deterministas (DFA), como la biblioteca `RE2` (con enlaces oficiales en Python `google-re2`, Go `regexp` y el crate `regex` de Rust). En lugar de explorar caminos individuales por retroceso, estos motores mantienen simultáneamente el conjunto de estados alcanzables al avanzar exactamente una posición por cada símbolo de la entrada, garantizando un tiempo de ejecución estrictamente lineal respecto a la longitud del texto y eliminando por construcción la clase de vulnerabilidad conocida como ReDoS (_Regular Expression Denial of Service_).

=== Modelo Matemático

Considérese un patrón regular con cuantificadores anidados $R = ("a"+)+ "b"$ y una cadena de entrada de longitud $n + 1$ dada por $w = a^n c$, donde $c in.not {a, b}$. Como el símbolo final $c$ impide satisfacer el literal `"b"`, el reconocimiento debe fallar tras examinar las posibles descomposiciones de los $n$ caracteres $a$ dentro del grupo repetido `a+`.

Cada intento del motor NFA con retroceso equivale a particionar el entero $n$ en una suma ordenada (composición) de $k$ bloques positivos $n_1 + n_2 + dots.c + n_k = n$, con $1 <= k <= n$. Dado que existen $n - 1$ posiciones internas entre los $n$ símbolos donde se puede insertar o no un corte de bloque, el número total de composiciones exploradas antes del rechazo satisface:

$ T_"nfa"(n) >= sum_(k=1)^n binom(n - 1, k - 1) = 2^(n - 1) $

En consecuencia, el tiempo de ejecución en el peor caso crece de forma exponencial, $T_"nfa"(n) = cal(O)(2^n)$ y $T_"nfa"(n) = Omega(2^n)$: incrementar la longitud de la entrada en una sola unidad duplica el número de transiciones evaluadas por el motor.

En contraste, considérese la simulación de Thompson sobre el NFA equivalente $M = (Q, Sigma, delta, q_0, F)$ con $|Q| = m$ estados fijos determinados únicamente por el tamaño del patrón compilado. Sea $S_0 = "clausura"_epsilon({q_0})$ el conjunto inicial de estados activos. Para cada símbolo $w_i$ de la cadena ($1 <= i <= n$), el motor calcula una sola vez el siguiente conjunto sin repetir estados duplicados:

$ S_i = union.big_(q in S_(i-1)) "clausura"_epsilon(delta(q, w_i)), quad |S_i| <= m $

Como cada paso examina a lo sumo $|Q| = m$ estados y sus transiciones salientes acotadas, y en un DFA precompilado la transición $delta_"dfa"(s, w_i)$ toma tiempo $cal(O)(1)$ por consulta en tabla, el coste total del reconocimiento sobre una cadena de longitud $n$ queda estrictamente acotado por:

$ T_"dfa"(n) = cal(O)(m dot n) = cal(O)(n) quad ("para" m "constante") $

La diferencia asintótica $cal(O)(n) << cal(O)(2^n)$ demuestra por qué la defensa definitiva contra ambigüedad exponencial exige reemplazar el algoritmo de evaluación (o eliminar estructuralmente toda ambigüedad de cuantificadores) junto con cuotas explícitas de longitud máxima $n <= n_"max"$.

=== Fronteras de Confianza

Todo campo textual proveniente de eventos externos (identificadores de enrutamiento, etiquetas de metadatos o encabezados de webhook) atraviesa una frontera de normalización previa al análisis sintáctico: primero se aplica una cota estricta de longitud máxima y luego se delega la validación a un autómata lineal `RE2`, impidiendo que el motor de expresiones regulares pueda bloquear el ciclo de vida del trabajador.

#diagram-frame(caption: "Comparación estructural entre un validador NFA con retroceso no acotado y una frontera defensiva basada en cuota de longitud y motor lineal RE2.")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.7pt + rgb("#334155"),
    node((0, 0), text(size: 8.2pt)[*Evento Entrante*\ Campo `routing_key`\ no confiable], fill: rgb("#f2f8fa"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8.2pt)[*Guarda de Longitud*\ `len(text) <= 128`\ Rechazo $cal(O)(1)$], fill: rgb("#fcf6f3"), stroke: 0.9pt + rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8.2pt)[*Motor Lineal `RE2`*\ Simulación DFA / NFA\ Tiempo $cal(O)(n)$], fill: rgb("#f3f9f5"), stroke: 0.9pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8.2pt)[*Antipatrón NFA*\ Retroceso $cal(O)(2^n)$\ Bloqueo de trabajador], fill: rgb("#fbf4f6"), stroke: 0.9pt + rgb("#881337"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8.2pt)[*Enrutador Seguro*\ Clave validada en\ presupuesto de CPU], fill: rgb("#f3f6fb"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7.4pt)[Flujo\ seguro], label-side: top, label-sep: 4pt),    edge((1, 0), (2, 0), "->", label: text(size: 7.4pt)[Acotado], label-side: top, label-sep: 4pt),    edge((2, 0), (2, 1), "->", label: text(size: 7.4pt)[Coincide], label-side: right, label-sep: 4pt),    edge((0, 0), (1, 1), "--", label: text(size: 7.4pt)[Sin cota\ ni DFA], label-side: right, label-sep: 4pt),  )
]

=== Diagnóstico del Defecto

El código siguiente pretende validar claves jerárquicas de enrutamiento de eventos mediante el módulo estándar `re`. La expresión combina cuantificadores anidados (`([a-z0-9]+[-_]?)+`) seguidos de un ancla final. Aunque coincide rápidamente con claves bien formadas, cualquier cadena alfanumérica moderadamente larga que termine en un carácter inválido dispara un número exponencial de retrocesos sobre los segmentos internos.

#code-block(
  ```python
  import re

  # Defecto 1: cuantificadores anidados con solapamiento en motor con retroceso
  ROUTING_KEY_RE = re.compile(r"^([a-z0-9]+[-_]?)+(\.[a-z0-9]+)+$")

  def is_valid_routing_key(raw_key):
      # Defecto 2: ausencia de límite máximo de longitud antes de evaluar la regex
      if not isinstance(raw_key, str):
          return False
      return ROUTING_KEY_RE.match(raw_key) is not None
  ```,
  lang: "python",
  title: "Antipatrón: validador de claves de evento con cuantificadores anidados en motor NFA",
)

=== Verificación de Invariantes

La prueba unitaria defensiva verifica tres invariantes sin introducir cargas destructivas: aceptación de claves jerárquicas legítimas, rechazo inmediato de entradas que exceden la cuota máxima de longitud y cumplimiento de un presupuesto temporal estricto (sub-milisegundo) frente a una cadena acotada de prueba que carece del sufijo esperado.

#code-block(
  ```python
  import time

  def test_valid_routing_keys_are_accepted():
      assert is_valid_routing_key("billing.credit-card.settled") is True
      assert is_valid_routing_key("orders_v2.eu-west.created") is True

  def test_overlong_routing_key_is_rejected_immediately():
      oversized = "a" * 200 + ".event"
      assert is_valid_routing_key(oversized) is False

  def test_ambiguous_non_matching_input_finishes_in_linear_budget():
      # Entrada de prueba acotada sin sufijo válido para verificar tiempo lineal
      sample = "a" * 64 + "!"
      start = time.perf_counter()
      result = is_valid_routing_key(sample)
      elapsed_ms = (time.perf_counter() - start) * 1000.0

      assert result is False
      assert elapsed_ms < 5.0
  ```,
  lang: "python",
  title: "Suite pytest: validez sintáctica, cuota de longitud y presupuesto temporal lineal",
)

=== Remediación

La remediación elimina simultáneamente las dos causas raíz: reemplaza el motor con retroceso por `re2` (garantizando complejidad $cal(O)(n)$), reescribe el patrón de forma estructuralmente no ambigua exigiendo delimitadores explícitos entre segmentos y aplica una guarda temprana `len(raw_key) > MAX_ROUTING_KEY_LEN` antes de invocar el autómata.

#code-block(
  ```diff
  -import re
  +import re2
  +
  +MAX_ROUTING_KEY_LEN = 128
  +SEGMENT = r"[a-z0-9]+(?:[-_][a-z0-9]+)*"
  
  -ROUTING_KEY_RE = re.compile(r"^([a-z0-9]+[-_]?)+(\.[a-z0-9]+)+$")
  +ROUTING_KEY_RE = re2.compile(rf"^{SEGMENT}(?:\.{SEGMENT})+$")
   
   def is_valid_routing_key(raw_key):
  -    if not isinstance(raw_key, str):
  +    if not isinstance(raw_key, str) or len(raw_key) > MAX_ROUTING_KEY_LEN:
           return False
  -    return ROUTING_KEY_RE.match(raw_key) is not None
  +    return ROUTING_KEY_RE.fullmatch(raw_key) is not None
  ```,
  lang: "diff",
  title: "Parche defensivo: migración a motor lineal RE2, patrón no ambiguo y cuota de longitud",
)

#callout(kind: "rojo", title: "Limitaciones de los tiempos de espera frente a la corrección algorítmica")[
  Rodear un motor con retroceso mediante un _timeout_ externo atenúa parcialmente el bloqueo de un único hilo, pero no resuelve el agotamiento sostenido de CPU cuando múltiples mensajes concurrentes consumen cada uno la cuota entera de espera. La defensa primaria en servicios expuestos a entradas asíncronas debe ser la adopción de motores lineales (`RE2`) combinada con análisis estático de expresiones regulares en la canalización de integración continua.
]

== Agotamiento por Descompresión y Colisiones

=== Fundamento Teórico

Muchos flujos de mensajería y pasarelas HTTP admiten compresión transparente (`Content-Encoding: gzip`, flujos `zlib` o archivos `zip` adjuntos en eventos) para reducir el ancho de banda en la red. Si el consumidor delega la descompresión a una llamada monolítica en memoria antes de inspeccionar la tasa de expansión, un flujo comprimido de apenas unos kilobytes puede expandirse en órdenes de magnitud y agotar la memoria RAM del proceso. El riesgo se agrava en archivos `zip` porque los encabezados de directorio central declaran un tamaño descomprimido no verificado criptográficamente; un consumidor defensivo jamás debe confiar en los metadatos del encabezado, sino contabilizar los bytes realmente emitidos durante una lectura incremental por bloques.

En la misma familia de agotamiento algorítmico se sitúan las colisiones adversarias en tablas hash (_HashDoS_). Al decodificar objetos JSON, cabeceras HTTP o parámetros de eventos en mapas asociativos, la complejidad esperada de inserción es $cal(O)(1)$ por clave bajo una distribución uniforme de cubetas. Sin embargo, si la función de dispersión es determinista y sin clave secreta (como variantes clásicas de `DJB2`, `FNV-1a` o `MurmurHash` con semilla fija), un conjunto de claves diseñado para compartir el mismo índice degrada la tabla en una lista enlazada, elevando el tiempo de inserción de $n$ claves hasta $cal(O)(n^2)$ y paralizando el procesador del trabajador.

La mitigación estructural combina dos capas independientes. Frente a la expansión de flujos, el descompresor debe operar en modo _streaming_ con una cuota estricta de bytes acumulados, un límite en la razón de expansión y un techo sobre el número de entradas en archivos contenedores. Frente a las colisiones de tablas hash, el entorno de ejecución debe emplear una función de dispersión con clave secreta aleatoria por proceso —específicamente `SipHash-2-4` o `SipHash-1-3`, estándar en intérpretes modernos como Python (mediante `PYTHONHASHSEED=random`), Rust y Ruby—, complementada con cuotas máximas de claves y profundidad de anidamiento por evento.

=== Modelo Matemático

Sea $B_"comp" > 0$ el número de bytes comprimidos leídos de un flujo `gzip` o `zip`, y $B_"raw"$ la cantidad acumulada de bytes descomprimidos emitidos hasta el paso $t$. La razón empírica de expansión se define como:

$ rho = B_"raw" / B_"comp" $

Dado que los algoritmos basados en DEFLATE pueden alcanzar factores de compresión superiores a $1000:1$ sobre secuencias altamente redundantes, acotar exclusivamente $B_"comp"$ en el balanceador de carga no garantiza un límite seguro de memoria en el consumidor. Un descompresor defensivo por bloques evalúa en cada iteración $t$ la invariante combinada:

$ B_"raw"^(t) <= min(B_"max", rho_"max" dot max(B_"comp"^(t), B_"min")) $

donde $B_"max"$ fija el techo absoluto de memoria permitido por evento, $rho_"max"$ limita la amplificación relativa y $B_"min"$ evita falsos rechazos sobre cargas legítimas diminutas con sobrecarga fija de cabeceras. Si la condición se viola en cualquier bloque, el flujo se aborta inmediatamente con uso de memoria estrictamente acotado por $cal(O)(B_"max")$.

Por otro lado, considérese una tabla hash con $M$ cubetas y factor de carga $alpha = n / M$ que almacena $n$ claves distintas $k_1, dots.c, k_n in U$. Sea $cal(H) = {h_K : U -> {0, dots.c, M - 1}}$ una familia de funciones hash parametrizadas por una clave secreta $K$ generada con entropía criptográfica al iniciar cada proceso (como la clave de $128$ bits de `SipHash-2-4`). Para todo par de claves distintas $x != y$, la probabilidad de colisión satisface:

$ "Pr"_K [h_K(x) = h_K(y)] <= 1 / M $

Bajo esta propiedad, el coste esperado de insertar $n$ claves se mantiene estrictamente lineal respecto al tamaño de la entrada:

$ EE[T_"hash"(n)] = sum_(i=1)^n (1 + (i - 1) / M) = n + (n(n - 1)) / (2 M) = cal(O)(n dot (1 + alpha)) $

En contraste, cuando el motor utiliza una función determinista pública sin semilla secreta y todas las claves colisionan en una única cubeta ($h(k_1) = h(k_2) = dots.c = h(k_n)$), cada nueva inserción debe recorrer toda la cadena previa, produciendo un coste cuadrático:

$ T_"col"(n) = sum_(i=1)^n i = (n(n + 1)) / 2 = cal(O)(n^2) $

La combinación de dispersión con clave secreta por proceso (`SipHash`) y una cuota explícita de cardinalidad $n <= n_"max"$ elimina la predictibilidad de colisiones y mantiene acotado el presupuesto de CPU de cada consumidor.

=== Fronteras de Confianza

Todo flujo comprimido entra primero a un medidor incremental que impone cotas de bytes y razón de expansión antes de materializar el texto JSON; posteriormente, el decodificador valida el límite de claves y deposita los campos en estructuras protegidas por dispersión con semilla secreta aleatoria por proceso.

#diagram-frame(caption: "Frontera defensiva de descompresión incremental con cuotas de expansión y protección contra colisiones mediante SipHash.")[
  #diagram(
    spacing: (26mm, 15mm),
    node-stroke: 0.7pt + rgb("#475569"),
    edge-stroke: 0.7pt + rgb("#334155"),
    node((0, 0), text(size: 8.2pt)[*Flujo Comprimido*\ `gzip` / `zip` entrante\ $B_"comp"$ bytes], fill: rgb("#f2f8fa"), corner-radius: 3pt, inset: 7pt),
    node((1, 0), text(size: 8.2pt)[*Descompresor por Bloques*\ $B_"raw" <= B_"max"$\ $rho <= rho_"max"$], fill: rgb("#fcf6f3"), stroke: 0.9pt + rgb("#9a3412"), corner-radius: 3pt, inset: 7pt),
    node((2, 0), text(size: 8.2pt)[*Parser con `SipHash`*\ Semilla aleatoria\ Límite $n <= n_"max"$], fill: rgb("#f3f9f5"), stroke: 0.9pt + rgb("#14532d"), corner-radius: 3pt, inset: 7pt),
    node((1, 1), text(size: 8.2pt)[*Rechazo 413 / DLQ*\ Cuota de expansión\ o claves excedida], fill: rgb("#fbf4f6"), stroke: 0.9pt + rgb("#881337"), corner-radius: 3pt, inset: 7pt),
    node((2, 1), text(size: 8.2pt)[*Trabajador Protegido*\ Memoria y CPU\ acotadas en $cal(O)(n)$], fill: rgb("#f3f6fb"), corner-radius: 3pt, inset: 7pt),
    edge((0, 0), (1, 0), "->", label: text(size: 7.4pt)[Chunks], label-side: top, label-sep: 4pt),    edge((1, 0), (2, 0), "->", label: text(size: 7.4pt)[Dentro\ de cuota], label-side: top, label-sep: 4pt),    edge((2, 0), (2, 1), "->", label: text(size: 7.4pt)[Mapa\ seguro], label-side: right, label-sep: 4pt),    edge((1, 0), (1, 1), "->", label: text(size: 7.4pt)[Exceso\ $B_"raw"$ / $rho$], label-side: right, label-sep: 4pt),    edge((2, 0), (1, 1), "->", label: text(size: 7.4pt)[$n > n_"max"$], label-side: right, label-sep: 4pt),  )
]

=== Diagnóstico del Defecto

El siguiente antipatrón refleja dos errores combinados: invocar `gzip.decompress` de forma monolítica sin restricción de tamaño de salida ni razón de expansión, y clasificar las claves del objeto resultante en una tabla personalizada basada en una función hash determinista sin semilla secreta (`djb2`) y sin límite de cardinalidad.

#code-block(
  ```python
  import gzip
  import json

  def unkeyed_djb2(key, buckets=64):
      # Defecto 1: función hash determinista sin semilla secreta por proceso
      h = 5381
      for ch in key:
          h = ((h << 5) + h) + ord(ch)
      return h % buckets

  def ingest_compressed_event(compressed_bytes):
      # Defecto 2: descompresión monolítica sin cota de bytes ni razón de expansión
      raw_bytes = gzip.decompress(compressed_bytes)

      # Defecto 3: decodificación sin techo en el número de claves
      data = json.loads(raw_bytes.decode("utf-8"))
      buckets = {i: [] for i in range(64)}
      for k, v in data.items():
          buckets[unkeyed_djb2(k)].append((k, v))
      return buckets
  ```,
  lang: "python",
  title: "Antipatrón: descompresión monolítica sin cuotas y dispersión determinista sin clave",
)

=== Verificación de Invariantes

La suite `pytest` comprueba tres propiedades mediante entradas de prueba pequeñas y seguras: aceptación de un evento comprimido legítimo dentro de cuota, aborto inmediato cuando una carga redundante acotada ($4096$ bytes de ceros comprimidos) excede la cuota de prueba de $1024$ bytes o la razón máxima de expansión, y aislamiento criptográfico de cubetas cuando cambian las semillas aleatorias del proceso junto con el límite máximo de claves.

#code-block(
  ```python
  import gzip
  import json
  import pytest

  def test_legitimate_compressed_event_is_accepted():
      raw = json.dumps({"event": "order.paid", "amount": 2500}).encode("utf-8")
      compressed = gzip.compress(raw)
      result = ingest_compressed_event(compressed, max_raw_bytes=1024)
      assert result["event"] == "order.paid"

  def test_excessive_expansion_aborts_before_full_materialization():
      # Carga de prueba pequeña (4 KiB) frente a una cuota estricta de 1 KiB
      redundant = gzip.compress(b"\x00" * 4096)
      with pytest.raises(ValueError, match="decompression_quota_exceeded"):
          ingest_compressed_event(redundant, max_raw_bytes=1024, max_ratio=8.0)

  def test_key_limit_and_keyed_bucket_dispersion_are_enforced():
      many_keys = {f"k{i}": i for i in range(60)}
      compressed = gzip.compress(json.dumps(many_keys).encode("utf-8"))
      with pytest.raises(ValueError, match="too_many_keys"):
          ingest_compressed_event(compressed, max_keys=32)

      b1 = keyed_bucket("tenant_alpha", seed=b"\x01" * 16, buckets=1024)
      b2 = keyed_bucket("tenant_alpha", seed=b"\x02" * 16, buckets=1024)
      assert b1 != b2
  ```,
  lang: "python",
  title: "Suite pytest: cuotas incrementales de descompresión, límite de claves y dispersión con semilla",
)

=== Remediación

El parche reemplaza `gzip.decompress` por un objeto incremental `zlib.decompressobj(16 + zlib.MAX_WBITS)` que limita cada lectura mediante `max_length`, verifica de forma continua tanto el límite absoluto de bytes como la razón de expansión, sustituye el hash determinista por una dispersión con clave aleatoria por proceso (equivalente al modelo `SipHash` del entorno de ejecución) y restringe la cantidad máxima de claves permitidas por evento.

#code-block(
  ```diff
  -import gzip
  +import hashlib
   import json
  +import os
  +import zlib
  +
  +PROCESS_HASH_KEY = os.urandom(16)
  +DEFAULT_MAX_RAW_BYTES = 65_536
  +DEFAULT_MAX_RATIO = 20.0
  +MIN_RATIO_FLOOR_BYTES = 512
  +DEFAULT_MAX_KEYS = 256
  
  -def unkeyed_djb2(key, buckets=64):
  -    h = 5381
  -    for ch in key:
  -        h = ((h << 5) + h) + ord(ch)
  -    return h % buckets
  +def keyed_bucket(key, seed=PROCESS_HASH_KEY, buckets=64):
  +    digest = hashlib.blake2b(
  +        key.encode("utf-8"), key=seed, digest_size=8
  +    ).digest()
  +    return int.from_bytes(digest, "little") % buckets
  +
  +def safe_gzip_decompress(compressed_bytes, max_raw_bytes, max_ratio):
  +    comp_len = max(len(compressed_bytes), MIN_RATIO_FLOOR_BYTES)
  +    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
  +    out = bytearray()
  +    chunk = decompressor.decompress(compressed_bytes, max_raw_bytes + 1)
  +    out.extend(chunk)
  +    if decompressor.unconsumed_tail or len(out) > max_raw_bytes:
  +        raise ValueError("decompression_quota_exceeded")
  +    if (len(out) / comp_len) > max_ratio:
  +        raise ValueError("decompression_quota_exceeded")
  +    return bytes(out)
   
  -def ingest_compressed_event(compressed_bytes):
  -    raw_bytes = gzip.decompress(compressed_bytes)
  -    data = json.loads(raw_bytes.decode("utf-8"))
  -    buckets = {i: [] for i in range(64)}
  -    for k, v in data.items():
  -        buckets[unkeyed_djb2(k)].append((k, v))
  -    return buckets
  +def ingest_compressed_event(
  +    compressed_bytes,
  +    max_raw_bytes=DEFAULT_MAX_RAW_BYTES,
  +    max_ratio=DEFAULT_MAX_RATIO,
  +    max_keys=DEFAULT_MAX_KEYS,
  +):
  +    raw_bytes = safe_gzip_decompress(
  +        compressed_bytes, max_raw_bytes, max_ratio
  +    )
  +    data = json.loads(raw_bytes.decode("utf-8"))
  +    if not isinstance(data, dict) or len(data) > max_keys:
  +        raise ValueError("too_many_keys")
  +    return data
  ```,
  lang: "diff",
  title: "Parche defensivo: descompresión incremental con cuotas, límite de claves y hash con semilla",
)

#callout(kind: "azul", title: "Semillas aleatorias por proceso y configuración del intérprete")[
  En Python 3, el diccionario nativo `dict` emplea `SipHash-1-3` (o `SipHash-2-4` según versión) con una semilla aleatoria generada al arranque desde el generador criptográfico del sistema operativo. Fijar `PYTHONHASHSEED=0` en contenedores de producción para intentar obtener depuración determinista desactiva esta defensa y reintroduce colisiones predecibles en $cal(O)(n^2)$. La regla operativa es mantener siempre la aleatorización por proceso habilitada en producción y complementar el diccionario nativo con límites explícitos de cardinalidad y profundidad JSON.
]

#callout(kind: "morado", title: "Síntesis arquitectónica del modelo Chaski")[
  Un sistema distribuido asíncrono resiliente encadena cuatro invariantes no negociables: aislamiento criptográfico y cuarentena DLQ en el bróker, autenticación `HMAC-SHA256` sobre bytes crudos con bloqueo atómico de repetición en webhooks, evaluación de patrones en tiempo estrictamente lineal mediante autómatas deterministas (`RE2`), y descompresión incremental con cuotas junto a tablas hash con clave secreta (`SipHash`). Preservar estos límites en cada relevo garantiza que las fallas locales permanezcan contenidas y nunca escalen a colapsos sistémicos.
]

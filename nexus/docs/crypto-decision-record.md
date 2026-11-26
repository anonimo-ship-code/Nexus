# Decisión criptográfica 001 — perfil de contenido

**Estado:** integrada como primitiva Android; pendiente de pruebas de vectores DSTU, interoperabilidad y auditoría de protocolo antes de habilitar mensajería.

## Decisión

El perfil de contenido previsto es `Kalyna-512/512-GCM` del estándar ucraniano DSTU 7624:2014, con sus propias reglas de GHASH, nonce, etiqueta y límites por clave. No se usará GCM de NIST SP 800-38D ni se construirá una variante personal.

## Corrección importante

SP 800-38D restringe su GCM a bloques de 128 bits y por eso no define Kalyna-512. DSTU 7624 define perfiles Kalyna de 128, 256 y 512 bits y modos GCM/CCM para ellos. El nombre “GCM” no permite mezclar ambos estándares: NEXUS seguirá exactamente DSTU y sus vectores.

## Primitivas complementarias

| Función | Propuesta | Razón |
|---|---|---|
| Establecimiento | ML-KEM-1024 híbrido con secreto clásico efímero | Resistencia postcuántica y continuidad |
| Identidad | Firma moderna separada, pendiente de biblioteca | Un KEM no autentica |
| Forward secrecy | Ratchet de claves efímeras por sesión/mensaje | Limita impacto de compromiso |
| KDF de contraseña | Argon2id, calibrado en Android | Dificulta ataque offline |
| Derivación de protocolo | HKDF con hash mantenido | Separación de claves/contextos |
| Aleatoriedad | `SecureRandom` del sistema | IDs y nonces impredecibles |

## Integración Android

NEXUS usa la API de bajo nivel de Bouncy Castle 1.86, sin registrar ni reemplazar el proveedor criptográfico del sistema:

- `DSTU7624Engine(512)` + `KGCMBlockCipher` para Kalyna-512/512-GCM.
- `MLKEMKeyPairGenerator`, `MLKEMGenerator` y `MLKEMExtractor` con `MLKEMParameters.ml_kem_1024`.
- El contenido se encuadra a bloques de 64 bytes y el AAD del protocolo se canoniza a múltiplos de 64 bytes. Así se evita depender de comportamiento parcial no confirmado de forma independiente.

## Criterios de salida

1. Vectores oficiales DSTU para Kalyna-512/512-GCM en CI.
3. Rechazo verificable de nonce repetido, etiqueta inválida y tamaños no permitidos.
4. Pruebas cruzadas con una segunda implementación independiente.
5. Revisión externa del diseño de sesión y límites por clave.

Si cualquiera falla, no se improvisa un sustituto.


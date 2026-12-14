# PQC Purple Engine

Motor Purple Team para auditoria PQC (Modulo 1), remediacion asistida por Ollama con guardrails y espejo (Modulo 2), y deception activa en contenedores endurecidos (Modulo 3) con feedback loop M3->M2.

## Uso rapido (pqc_engine.py)

- Ciclo completo: python3 pqc_engine.py full --ollama-host http://<IP-OLLAMA>:11434
- Escaneo CBOM: python3 pqc_engine.py scan
- Remediacion: python3 pqc_engine.py remediate --ollama-host http://<IP-OLLAMA>:11434
- Deception: python3 pqc_engine.py deception up --count 2 | analyze | down

## Pruebas

pytest

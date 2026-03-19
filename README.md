# Cyber Log Analyzer

## Objectif
Outil Python pour analyser des logs et détecter les comportements suspects (tentatives de brute force, IP suspectes).

## Fonctionnalités
- Analyse des logs
- Détection de tentatives de login échouées
- Calcul d’un score de risque par IP
- Export CSV
- Command line interface (CLI)

## Installation
```bash
git clone <repo_url>
cd log-analyzer-cyber
python -m venv venv
source venv/bin/activate  # Windows : venv\Scripts\activate
pip install -r requirements.txt
# Detecção e mitigação de DDoS em SDN com aprendizado de máquina

Código dos experimentos do artigo científico, sobre a disciplina de Projeto Integrador - Práticas de Extensão VI onde avaliamos a detecção e mitigação de ataques DDoS em redes
definidas por software (SDN). O ambiente usa Mininet, um controlador OpenFlow
(OS-Ken/Ryu) e modelos de aprendizado de máquina (Decision Tree, Random Forest e SVM).

> O dataset (CICDDoS2019), os resultados das execuções, os modelos treinados, o
> artigo e a apresentação **não** estão neste repositório. Apenas o código e as
> instruções de cada etapa.

## Estrutura

O projeto foi desenvolvido em três etapas incrementais. Cada pasta traz os arquivos
da etapa e uma subpasta `before/` com a versão anterior dos arquivos que foram
modificados, para comparação.

### `operational-stage/` — mitigação controlada (sem ML)

Mede o caminho de decisão e aplicação do bloqueio (DROP via OpenFlow) usando um
gatilho fixo por IP, sem inferência de ML e sem gerar DDoS. Verifica também se o
cliente legítimo continua sem perdas.

- `controller/`: `switch.py` (switch OpenFlow com `bloquear_ip`, FlowMod e Barrier) e `monitor.py` (coleta de estatísticas de fluxo).
- `tools/run_operational_experiment.py`: roda as repetições, cria a topologia no Mininet e grava CSV/JSON dos resultados.
- `tools/operational_probe.py`: sondas UDP usadas para observar o instante do corte.
- `tests/`: testes das métricas.
- `EXPERIMENTO_OPERACIONAL.md`: protocolo, métricas e como interpretá-las.

### `ml-stage/` — sensor com ML conectado à mitigação

Liga a inferência real dos modelos ao bloqueio OpenFlow. Um sensor captura os
pacotes, fecha janelas de 500 ms por IP de origem, extrai seis atributos e classifica.
Quando o modelo prediz ataque, o controlador aplica o DROP.

- `ml/live_sensor.py` e `ml/live_features.py`: captura de pacotes, extração dos atributos e inferência.
- `ml/train_live_models.py`: treino local de Decision Tree, Random Forest e SVM.
- `controller/ml_switch.py` e `controller/switch.py`: controlador que recebe a decisão do sensor e bloqueia a origem.
- `tools/run_ml_experiment.py`: coleta dados, treina e avalia os cenários (benigno, UDP, SYN e UDP distribuído).
- `tools/ml_traffic.py`: gerador de tráfego com taxa limitada.
- `tools/compare_ml_results.py`: compara os resultados entre modelos.
- `tests/`: testes do sensor e da integração.
- `EXPERIMENTO_ML.md`: arquitetura, treino, cenários e métricas de tempo.

### `projeto-stage/` — bateria alinhada ao projeto (C0 a C5)

Compara seis configurações: C0 (tráfego normal sem defesa), C1 (ataque sem defesa),
C2 (limiar fixo de pacotes/s), C3 (Decision Tree), C4 (Random Forest) e C5 (SVM),
com ataque distribuído em duas intensidades.

- `ml/calibrate_threshold.py`: calibra o limiar a partir das amostras benignas de treino.
- `ml/evaluation_metrics.py`: acurácia, precisão, recall, F1 e taxa de falsos positivos.
- `ml/live_sensor.py` e `ml/live_features.py`: sensor com suporte à referência por limiar.
- `controller/switch.py`: controlador usado na bateria.
- `tools/run_project_experiment.py`: executa as 63 avaliações com ordem aleatorizada.
- `tools/run_ml_experiment.py`: runner base reaproveitado da etapa de ML.
- `tests/`: testes das métricas.
- `EXPERIMENTO_PROJETO.md`: protocolo da bateria e limites da interpretação.

## Requisitos

- Ubuntu/WSL com Python 3, Mininet e Open vSwitch.
- OS-Ken (compatível com Ryu), `scikit-learn`, `numpy`, `pandas`.
- `iperf3` e `hping3` para geração de carga.
- Permissão de `sudo` para criar a rede virtual.

## Como executar

Cada etapa documenta seu comando em seu `EXPERIMENTO_*.md`. Resumo:

```bash
# Etapa operacional
sudo python3 tools/run_operational_experiment.py --repetitions 20

# Etapa de ML (coleta, treino e avaliação)
sudo python3 tools/run_ml_experiment.py --collect --include-control --repetitions 3

# Bateria C0-C5 (usa modelos já treinados)
sudo python3 tools/run_project_experiment.py \
  --models-dir ml/models/<diretorio_dos_modelos> --repetitions 3 --rates 750 1500
```

Testes unitários de cada etapa:

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```

## Observações

- Todo o tráfego de ataque é gerado dentro de uma rede Mininet isolada, com taxa limitada e destino fixo (`10.0.0.5`). Não há `--flood` nem spoofing.
- Os modelos locais usam atributos de janelas de 500 ms, diferentes dos 12 atributos dos modelos treinados com o CICDDoS2019. Os resultados não demonstram generalização para tráfego real.

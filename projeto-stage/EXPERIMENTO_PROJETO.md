# Bateria alinhada ao projeto de TCC: C0-C5

Esta rotina acrescenta a referência por limiar e o SYN distribuído à avaliação
operacional. Preserva os modelos existentes e os dados das baterias anteriores.

```bash
cd /home/matheus/tcc-sdn
sudo python3 tools/run_project_experiment.py \
  --models-dir ml/models/ml_live_20261017_191241_e6837d \
  --repetitions 3 --rates 750 1500
```

São 63 avaliações: três C0 e três repetições de cada combinação de C1-C5,
dois ataques distribuídos e duas intensidades. C0 usa tráfego normal sem defesa;
C1 usa ataque sem defesa; C2 usa limiar; C3, C4 e C5 usam DT, RF e SVM.

O corte do limiar é calibrado a partir das amostras benignas de TREINO da coleta
local anterior. A regra predefinida é 1,5 vez o maior valor observado de pacotes/s.
O valor e o hash da base de calibração ficam em `threshold.json`. Não se escolhe
um novo corte após observar o resultado das avaliações.

As origens maliciosas são h1, h2 e h3; a vítima é h5; o cliente legítimo é h4.
Cada avaliação cria uma rede e seus próprios processos, com nomes exclusivos.
Não usa `mn -c`, não remove `s1` e não altera o controlador interativo existente.

Links, duração de seis segundos, taxa alvo legítima de 6 Mbit/s, payload UDP,
coleta em janelas de 500 ms e DROP temporário de 30 s permanecem constantes.
O gerador tem taxa limitada e destino fixo dentro da topologia. A taxa solicitada
não deve ser confundida com a taxa real observada na captura.

## Saída

Cada execução cria `results/project_<data>_<id>/`:

- `protocol.json`: parâmetros, ordem aleatorizada, hashes e agenda completa;
- `threshold.json`: calibração congelada;
- `trial_NNN.json`: resultado de uma avaliação;
- `trials.json` e `trials.csv`: todas as avaliações, inclusive falhas;
- `summary.json`: médias e desvios separados por código, ataque e intensidade;
- `sources/`: cópia das fontes executadas;
- subpastas de sessões: janelas, predições, eventos, CPU/RAM, pings, iperf3,
  estatísticas e tabela OpenFlow.

As métricas preditivas online usam janelas ativas completas entre +1,0 s e +5,5 s
da fase de carga. Registram TP/TN/FP/FN, acurácia, precisão, recall, F1 e taxa de
falsos positivos. Janelas sem pacotes são excluídas e quantificadas. Métricas sem
denominador ficam ausentes. C0 e C1 não possuem classificador e não recebem
acurácia ou recall artificiais.

Tempo de detecção inclui a espera pela janela. O intervalo decisão→Barrier inclui
comunicação e filas. Para o ataque distribuído, também se mede o intervalo entre
o primeiro pacote observado e a confirmação do bloqueio da última origem.
O início é observado em userspace, e Barrier não é um timestamp interno exato
de descarte. Captura de entrada/saída e regra OpenFlow complementam a evidência.

## Limites e escrita do artigo

Esta bateria usa versões locais dos modelos, separadas dos modelos CICDDoS2019
offline. Não demonstra transferência direta de um dataset para o outro.
As taxas observadas em interfaces virtuais dependem de offloads, que devem ser
documentados. O SYN para a porta 8080 é uma carga de pacotes com respostas do
kernel; não demonstra esgotamento da fila de conexões de um serviço nessa porta.

CPU e RSS abrangem os processos monitorados, não o sistema inteiro. CPU de 100%
equivale a um núcleo. RSS é registrado em MiB; converter para MB decimais de
forma explícita se essa unidade for usada no artigo.

Três repetições são uma ampliação inicial. A quantidade final deve ser definida
considerando dispersão e viabilidade, sem tratar centenas de janelas da mesma
sessão como centenas de repetições independentes.

```bash
.venv/bin/python -m unittest discover -s tests -p 'test_*.py'
```

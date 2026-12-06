# Sensor e mitigação com ML no Mininet

Esta etapa conecta inferência real de Decision Tree, Random Forest e SVM ao
OpenFlow DROP e mede os tempos e o impacto operacional. Os modelos locais ficam
em um diretório novo e identificado dentro de `ml/models/ml_live_<data>_<id>/`.
Os modelos e dados CICDDoS2019 anteriores são preservados.

## Arquitetura

O sensor `ml/live_sensor.py` captura os pacotes de entrada nas quatro portas dos
hosts e acompanha a saída pela porta da vítima. Não usa um extrator CICFlowMeter.
Para cada IP de origem, fecha janelas próximas de 500 ms e extrai seis atributos:

- pacotes por segundo;
- bytes IPv4 por segundo;
- tamanho médio do pacote IPv4;
- proporção de TCP SYN sem ACK;
- proporção de UDP;
- proporção de ICMP.

IP, identidade do host, rótulo do cenário e cenário de origem não entram no modelo.
Treino e inferência usam a mesma extração. São características de janelas locais,
com semântica diferente das 12 características dos modelos CICDDoS2019.

O sensor classifica os quatro hosts, inclusive o cliente legítimo. Uma predição
1 de um host ativo é enviada pelo socket Unix privado ao app
`controller/ml_switch.py`. Esse app desativa o gatilho fixo de h1 e chama
`bloquear_ip` somente após receber uma decisão do sensor. Não existe lista que
impeça h4 de ser bloqueado: um falso positivo fica visível no experimento.

A decisão leva um identificador que aparece nas janelas do sensor e nos eventos
de mitigação. O controlador correlaciona FlowMod/Barrier, trata erros e timeout e
evita reenviar regras durante seu período de bloqueio de 30 segundos. Sensor e
controlador são processos separados; CPU/RAM de cada um são amostradas.

## Treinamento local

O runner coleta nove sessões independentes: benigno, UDP e SYN, cada um em três
variações. As variações combinam taxas e tamanhos diferentes, com tráfego UDP
normal nos outros hosts e uma transferência TCP legítima simultânea.

As variantes 0 e 2 entram no treino; a variante 1 fica na validação. O rótulo vem
do cenário gerado, e somente janelas completas da fase estável são selecionadas.
Não há divisão aleatória de linhas da mesma sessão entre treino e validação.
As sessões de avaliação com mitigação são novas e não alimentam o treinamento.

O treino usa Decision Tree, Random Forest com 50 árvores e SVM RBF com
StandardScaler, pesos balanceados e semente fixa quando aplicável. O manifesto
registra as características, sessões, hashes e métricas de validação.

Esta classificação é calibrada para um conjunto pequeno de cenários controlados
do laboratório. Boa validação nesse conjunto não demonstra generalização para
tráfego real, para o CICDDoS2019 ou para ataques desconhecidos.

## Cenários operacionais

São avaliados benigno, UDP de um host, SYN de um host e UDP simultâneo de três
hosts. Cada emissão tem taxa limitada. Não se utiliza `--flood` nem spoofing. O
destino dos geradores é fixo em `10.0.0.5`, dentro da rede isolada do Mininet.
O cenário distribuído usa h1, h2 e h3 como origens; h4 é o cliente legítimo.

Os links são configurados com 10 Mbit/s. h4 executa uma transferência TCP com
taxa alvo de 6 Mbit/s, antes da carga e durante seis segundos de carga, além do
ping simultâneo. UDP usa até 1.500 pps por host e payload de 384 bytes na avaliação;
SYN usa `hping3` com intervalo explícito. A entrega do SYN, a resposta do kernel e
a taxa observada dependem do ambiente. O relatório usa as medições reais.

`--include-control` acrescenta os mesmos cenários sem mitigação. Essa referência
permite comparar o efeito da carga e do bloqueio; o ping anterior à carga sozinho
não isola esse efeito. Em cenários com carga limitada pode não haver degradação
mensurável, o que deve ser reportado sem alegar ganho de desempenho inexistente.

## Execução

No Ubuntu/WSL, para coletar, treinar e avaliar com referências sem mitigação:

```bash
cd /home/matheus/tcc-sdn
sudo python3 tools/run_ml_experiment.py --collect --include-control --repetitions 3
```

Para reutilizar os modelos locais já treinados:

```bash
sudo python3 tools/run_ml_experiment.py \
  --models-dir ml/models/ml_live_<data>_<id> \
  --include-control --repetitions 3
```

Somente a referência sem mitigação pode ser executada com `--control-only`.
É possível selecionar cenários com `--scenarios udp syn`, por exemplo.
As redes e os processos próprios são encerrados ao final de cada sessão.
Não se usa `mn -c`; a sessão interativa em `s1` permanece independente. A porta
17633 é reservada para o controlador do experimento; uma colisão é recusada.

## Tempos e evidências

Os timestamps vêm do relógio monotônico compartilhado pelo kernel Linux. As
medições de captura são em userspace, e não timestamps do hardware de rede.

- `inference_ms`: apenas a chamada `model.predict` de uma janela/host;
- `first_observed_packet_to_decision_ms`: inclui a espera pelo fechamento da
  janela e a classificação, contado do primeiro pacote de ataque observado;
- `first_observed_packet_to_barrier_ms`: acrescenta comunicação com o controlador
  e confirmação Barrier. Não usa o atraso artificial do experimento anterior;
- `controller_barrier_ms`: entrada em `bloquear_ip` até a resposta Barrier;
- `post_barrier_ingress_packets` e `post_barrier_delivered_packets`: verificam,
  em janelas completas posteriores à confirmação, se ainda há entrada de ataque
  e se o tráfego segue saindo pela porta da vítima.

A saída na porta da vítima é evidência de encaminhamento, não de processamento
pela aplicação da vítima. Barrier e captura não identificam com precisão o
instante interno de ativação do DROP. Throughput vem do receptor do iperf3, RTT e
perda do ping. CPU de 100% equivale a um núcleo; RAM é RSS de cada processo.

Uma avaliação com ML passa quando os atacantes esperados têm decisão correlacionada,
regra DROP, tráfego de entrada posterior e nenhuma entrega nas janelas verificadas,
sem bloqueios indevidos, sem erros de confirmação, sem perda na captura e sem
perda no ping legítimo. Falhas permanecem nos resultados, sem serem convertidas
em tempos zero. A referência sem mitigação pode apresentar perda legítima sob
carga; isso é uma medida do controle, não uma falha do classificador.

## Resultados e verificações

Cada execução cria `results/ml_live_<data>_<id>/`, com dataset rotulado quando há
coleta, configurações, hashes, arquivos dos modelos utilizados, CSV/JSON de
resultados e subpastas de sessões. As sessões guardam janelas do sensor, eventos
de mitigação, CPU/RAM, tabela OpenFlow, saídas iperf/ping e logs.

O resumo mantém as falhas e descreve os dados por modelo/cenário. Uma repetição por
combinação é teste de integração: não permite estimar variabilidade nem ordenar
modelos com confiança. Para o TCC final, amplie a quantidade de repetições,
varie a carga, fixe recursos da VM e execute sem cargas concorrentes.

```bash
.venv/bin/python -m unittest discover -s tests -p 'test_*.py'
```

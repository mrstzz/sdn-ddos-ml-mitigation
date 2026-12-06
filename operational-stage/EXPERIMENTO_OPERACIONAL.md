# Experimento operacional de mitigação controlada

O objetivo desta etapa é medir o caminho de decisão e aplicação de DROP, observar
o bloqueio no tráfego e verificar o cliente legítimo. A decisão ainda é um gatilho
controlado por IP. Não há inferência ML nem geração de DDoS nesta bateria.

## Execução

No Ubuntu/WSL:

```bash
cd /home/matheus/tcc-sdn
sudo python3 tools/run_operational_experiment.py --repetitions 20
```

O programa inicia seu próprio OS-Ken com monitor na porta local 16633 e cria uma
topologia de cinco hosts com nomes únicos. Mantém os IPs e papéis da topologia
original: h1 atacante de teste, h2/h3 ociosos, h4 legítimo e h5 vítima. Cada repetição
usa uma rede e um controlador novos; só esses recursos são encerrados ao final.
Não executa `mn -c` e não usa o switch `s1` da sessão interativa.

São feitos aquecimento, ping de referência e uma fase com ping legítimo simultâneo
a sondas UDP h1→h5. As sondas têm intervalo de 50 ms e payload de 16 bytes. Após
1 segundo contado do primeiro PacketIn do fluxo controlado, o gatilho envia o DROP.
Durante essa janela, os pacotes desse fluxo passam pelo controlador, sem instalar
uma regra de aprendizado que pudesse impedir os PacketIns seguintes. A configuração
normal do controlador mantém atraso zero, como no teste manual anterior.

## Arquivos

Uma pasta nova `results/operational_<data>_<id>/` guarda:

- `trials.csv`: uma linha por repetição, incluindo falhas;
- `summary.json`: média, desvio padrão amostral, mediana, mínimo, máximo e P95
  das repetições aprovadas; a quantidade de falhas aparece separadamente;
- `metadata.json`: parâmetros, relógio utilizado e hashes dos arquivos executados;
- `trial_NNN/mitigation_events.csv`: envio, Barrier, identificação e estado da decisão;
- `trial_NNN/probe_sent.csv` e `probe_received.csv`: sondas individuais;
- `trial_NNN/controller_resources.csv`: CPU/RAM amostradas a cada 100 ms;
- logs do controlador, tabela OpenFlow, estatísticas do monitor e saídas dos pings.

O monitor da sessão interativa continua usando `data/raw/flow_stats.csv`. O runner
direciona o monitor próprio para a pasta de cada repetição.

## Interpretação das métricas

`controller_send_ms` mede preparação e enfileiramento do FlowMod. O retorno de
`send_msg` não comprova transmissão física ou instalação da regra.

`controller_barrier_ms` vai da entrada de `bloquear_ip` até o handler da resposta
Barrier. Confirma o processamento das mensagens anteriores pelo switch, na ausência
de erro OpenFlow associado. Inclui filas, comunicação e despacho dos eventos; não é
o instante exato em que o hardware/dataplane passou a descartar. Erros, desconexões
e ausência de resposta em 5 s recebem estado de falha, nunca tempo zero de sucesso.

`probe_start_to_trigger_ms` inclui o atraso artificial configurado. Não representa
tempo de detecção de um classificador. O início é o timestamp imediatamente anterior
ao primeiro envio UDP, no processo emissor.
`probe_start_to_barrier_ms` vai desse mesmo início até a confirmação Barrier e
também inclui o atraso artificial; não é tempo total de detecção/mitigação por ML.

`observed_cutoff_lower_ms` e `observed_cutoff_upper_ms` localizam a interrupção
observada entre a emissão da última sonda entregue e a primeira sonda de uma cauda
continuamente ausente. `observed_probe_gap_ms` informa a resolução efetiva dessa
observação, geralmente próxima de 50 ms. São evidência por sondagem, não limites
rigorosos do instante interno de instalação: há transporte, escalonamento e descarte
do pacote que acionou o controlador. Timestamps de envio e recepção vêm do relógio
monotônico compartilhado pelos processos no mesmo kernel Linux.

Uma repetição só passa se houver uma decisão confirmada, regra DROP com contador
positivo, tráfego recebido antes do gatilho, pelo menos cinco sondas emitidas após
Barrier sem entrega e ping legítimo sem perda antes e durante o teste. Perda
transitória isolada não é classificada como interrupção persistente.

CPU abrange somente o processo OS-Ken e seu monitor; 100% equivale a um núcleo.
RAM é RSS do mesmo processo. Não são CPU/RAM do OVS, do sistema completo ou do ML.
O tráfego h4→h5 fornece perda e RTT; throughput de aplicação ainda não é medido.

Esta bateria é uma validação funcional e de instrumentação sob baixa carga. Para
resultados finais do TCC, fixe recursos da VM, execute sem outras cargas concorrentes
e acrescente cenários de carga/ataque, throughput e a decisão real dos modelos.

## Configuração manual e verificações

Variáveis opcionais: `TCC_RUN_ID`, `TCC_MITIGATION_CSV`, `TCC_FLOW_STATS_CSV`,
`TCC_TEST_TRIGGER` (0 desativa o gatilho por IP; padrão 1) e
`TCC_TEST_TRIGGER_DELAY` (segundos; padrão 0).

```bash
.venv/bin/python -m unittest discover -s tests -p 'test_operational_metrics.py'
```

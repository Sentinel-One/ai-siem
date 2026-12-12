(tgt.process.name in:anycase ('xmrig.exe','xmrig','xmr-stak.exe','nanominer.exe','nbminer.exe','t-rex.exe','phoenixminer.exe','lolminer.exe','gminer.exe','teamredminer.exe','srbminer-multi.exe','ccminer.exe','cpuminer.exe','minerd','minerd.exe','kdevtmpfsi','kinsing','xmrig-notls.exe')
 OR tgt.process.cmdline contains:anycase('stratum+tcp','stratum+ssl','stratum2+tcp','--donate-level','cryptonight','rx/0','--cpu-max-threads-hint','moneroocean','supportxmr','nanopool','c3pool','hashvault','minexmr','unmineable','herominers','2miners','f2pool','nicehash')
 OR event.dns.request contains:anycase('moneroocean','supportxmr','nanopool','c3pool','hashvault','minexmr','unmineable','herominers','2miners','f2pool','nicehash')
 OR indicator.name contains:anycase('Miner','Mining','Coinminer','CryptoMin'))
| group n=count(), first=min(event.time), last=max(event.time),
        procs=array_agg_distinct(tgt.process.name, 6), parents=array_agg_distinct(src.process.name, 6),
        cmds=array_agg_distinct(tgt.process.cmdline, 3), dns=array_agg_distinct(event.dns.request, 6),
        indicators=array_agg_distinct(indicator.name, 6)
  by endpoint.name, agent.uuid, event.type
| sort -n
| limit 5000

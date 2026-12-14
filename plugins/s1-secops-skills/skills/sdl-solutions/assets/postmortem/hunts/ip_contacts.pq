event.type in ('IP Connect','IP Listen')
(dst.ip.address in ('203.0.113.10','198.51.100.20') OR src.ip.address in ('203.0.113.10','198.51.100.20'))
| group n=count(), first=min(event.time), last=max(event.time), procs=array_agg_distinct(src.process.name, 6)
  by endpoint.name, agent.uuid, event.network.direction, event.network.connectionStatus, src.ip.address, dst.ip.address, dst.port.number
| sort -n
| limit 5000

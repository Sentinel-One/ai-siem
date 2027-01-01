event.type = 'Process Creation'
src.process.name in:anycase ('w3wp.exe','iisexpress.exe','httpd.exe','httpd','nginx','tomcat9.exe','java.exe','php-cgi.exe','node.exe')
tgt.process.name in:anycase ('vbc.exe','csc.exe','cmd.exe','powershell.exe','pwsh.exe','whoami.exe','certutil.exe','net.exe','net1.exe','curl.exe','bitsadmin.exe','mshta.exe','rundll32.exe','regsvr32.exe','systeminfo.exe','nltest.exe','tasklist.exe','ipconfig.exe','hostname.exe','quser.exe','bash','sh','whoami','id','uname','curl','wget')
| group n=count(), first=min(event.time), last=max(event.time),
        users=array_agg_distinct(tgt.process.user, 4), cmds=array_agg_distinct(tgt.process.cmdline, 3)
  by endpoint.name, agent.uuid, src.process.name, tgt.process.name
| sort -n
| limit 10000

#!/usr/bin/python3
import ipaddress as ip, os, subprocess as sp, sys
assert os.environ.get("interface")=="wanoutside"
def run(*args):sp.run(args,check=True)
if sys.argv[1]=="deconfig":
    run("/usr/sbin/ip","-4","address","flush","dev","wanoutside","scope","global")
elif sys.argv[1] in ("bound","renew"):
    a=ip.IPv4Interface(os.environ["ip"]+"/"+os.environ["subnet"])
    gw=ip.IPv4Address(os.environ["router"].split()[0])
    assert gw in a.network and gw != a.ip
    current=sp.check_output(["/usr/sbin/ip","-4","-o","address","show","dev","wanoutside","scope","global"],text=True)
    if str(a) not in current:
        run("/usr/sbin/ip","-4","address","flush","dev","wanoutside","scope","global")
        run("/usr/sbin/ip","-4","address","add",str(a),"dev","wanoutside")
    run("/usr/sbin/ip","-4","route","replace","default","via",str(gw),"dev","wanoutside")

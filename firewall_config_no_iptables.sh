#!/bin/bash
# -D removes the iptables rows if they have already been added
sudo iptables -D INPUT -p tcp --dport 19000:19999 -j DROP
sudo iptables -D OUTPUT -p tcp --dport 19000:19999 -j DROP
sudo iptables -D INPUT -p udp --dport 19000:19999 -j DROP
sudo iptables -D OUTPUT -p udp --dport 19000:19999 -j DROP
# disable segmentation offloading 
# https://www.ibm.com/docs/en/linux-on-systems?topic=offload-tcp-segmentation
sudo ethtool -K eth0 tx off sg off tso off
sudo ethtool -K eth0 gro off lro off
sudo ethtool -K eth0 rx-gro-hw off
sudo ethtool -K lo tx off sg off tso off
sudo tc qdisc replace dev eth0 root pfifo limit 100000
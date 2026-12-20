nmcli connection show


sudo nmcli connection modify "Wired connection 1" ipv4.addresses 192.168.10.30/24 ipv4.dns 192.168.10.10 ipv4.method manual



sudo nmcli connection down "Wired connection 1"
sudo nmcli connection up "Wired connection 1"

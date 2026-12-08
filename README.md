# caddy-ssh-wol

wake-on-lan for ssh connections

depends on [caddy-wol](https://github.com/dulli/caddy-wol) and [caddy-l4](https://github.com/mholt/caddy-l4)

## behaviour

the handler proxies the connection to the upstream itself. 
if dialing fails, magic packet is sent and the dial retried until the host answers. 

## usage

```caddyfile
{
	layer4 {
		:2222 {
			@ssh ssh
			route @ssh {
				wake_on_lan aa:bb:cc:dd:ee:ff 192.168.1.100:22 192.168.1.255:9
			}
		}
	}
}
```

```caddyfile
wake_on_lan {
	mac aa:bb:cc:dd:ee:ff
	upstream 192.168.1.100:22
	broadcast_address 192.168.1.255:9
	interval 10m
}
```

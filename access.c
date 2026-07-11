

#include <linux/kernel.h>
#include <linux/module.h>

#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>

#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include <linux/skbuff.h>
#include <linux/init.h>

static void ipv6_handler(struct sk_buff *skb){
    printk(KERN_INFO "access: Handling IPv6 packet\n");
    struct ipv6hdr *ip_hd = ipv6_hdr(skb);
    if (ip_hd){
       
            printk(KERN_INFO "access: IPv6 packet version: %d\n", ip_hd->version);
            printk(KERN_INFO "access: IPv6 packet length: %d\n", ip_hd->tot_len);
            printk(KERN_INFO "access: IPv6 packet source address: %pI4\n", &ip_hd->saddr);
            printk(KERN_INFO "access: IPv6 packet destination address: %pI4\n", &ip_hd->daddr);
            printk(KERN_INFO "access: IPv6 packet type of service: %p\n", &ip_hd->tos);
            // access the tcp/udp header if needed
            if(ip_hd-> protocol== IPPROTO_TCP){
                struct tcphdr *tcp_hd = tcp_hdr(skb);
                if(tcp_hd){
                    printk(KERN_INFO "packet has TCP header\n");
                    printk(KERN_INFO "packet has TCP header\n");
                    printk(KERN_INFO "packet hasTCP  source port %p\n" ,tcp_hd->source);
                    printk(KERN_INFO "packet hasTCP  destination port %p\n", tcp_hd->dest);


                    int total = ntohs(ip_hd->tot_len);

                    int ip_hdr_len = ip_hd->ihl * 4;

                    unsigned char *payload =
    (unsigned char *)tcp_hd + tcp_hd->doff * 4;

    int payload_len= total-ip_hdr_len-tcp_hd->doff*4;


                    printk(KERN_INFO "%.*s\n", payload_len, payload);
                }
                else printk(KERN_INFO "access: TCP header not found\n");
                

            }
            else if(ip_hd->protocol== IPPROTO_UDP){
                
                struct udphdr *udp_hd = udp_hdr(skb);
                if(udp_hd){
                    printk(KERN_INFO "packet has UDP header\n");
                    printk(KERN_INFO "packet has UDP source port %p\n" ,udp_hd->source);
                    printk(KERN_INFO "packet has UDP destination port %p\n", udp_hd->dest);


                    // printing the udp payload
                    int payload_len =
    ntohs(udph->len) - 8;

                    printk(KERN_INFO "%.*s\n", payload_len, payload);
                }
                else printk(KERN_INFO "access: UDP header not found\n");
                

            }
    }
            
        else
            printk(KERN_INFO "access: IPv6 packet received (no hdr)\n");

}

static void ipv4_handler(struct sk_buff *skb){
    printk(KERN_INFO "access: Handling IPv4 packet\n");
    struct iphdr *ip_hd = ip_hdr(skb);// accessing ip header

    if (ip_hd){// checking for valid ip header

        // printing ip header details

         printk(KERN_INFO "access: IPv4 packet version: %d\n", ip_hd->version);
            printk(KERN_INFO "access: IPv4 packet length: %d\n", ip_hd->tot_len);
            printk(KERN_INFO "access: IPv4 packet source address: %pI4\n", &ip_hd->saddr);
            printk(KERN_INFO "access: IPv4 packet destination address: %pI4\n", &ip_hd->daddr);
            printk(KERN_INFO "access: IPv4 packet type of service: %p\n", &ip_hd->tos);



            // access the tcp/udp header if needed
            if(ip_hd-> protocol== IPPROTO_TCP){
                 struct tcphdr *tcp_hd = tcp_hdr(skb);
                if(tcp_hd){
                    // printing tcp header details
                    printk(KERN_INFO "packet has TCP header\n");
                    printk(KERN_INFO "packet has TCP header\n");
                    printk(KERN_INFO "packet hasTCP  source port %p\n" ,tcp_hd->source);
                    printk(KERN_INFO "packet hasTCP  destination port %p\n", tcp_hd->dest);


                    // printing the  payload
                    int total = ntohs(ip_hd->tot_len);

                    int ip_hdr_len = ip_hd->ihl * 4;

                    unsigned char *payload =
    (unsigned char *)tcp_hd + tcp_hd->doff * 4;

    int payload_len= total-ip_hdr_len-tcp_hd->doff*4;


                    printk(KERN_INFO "%.*s\n", payload_len, payload);
                }
                else printk(KERN_INFO "access: TCP header not found\n");
                

            }
            else if(ip_hd->protocol== IPPROTO_UDP){
                
                 struct udphdr *udp_hd = udp_hdr(skb);
                if(udp_hd){
                    // printing udp header details
                    printk(KERN_INFO "packet has UDP header\n");
                    printk(KERN_INFO "packet has UDP source port %p\n" ,udp_hd->source);
                    printk(KERN_INFO "packet has UDP destination port %p\n", udp_hd->dest);

                    // printing the udp payload
                    int payload_len =
    ntohs(udp_hd->len) - 8;

                    printk(KERN_INFO "%.*s\n", payload_len, payload);

                }
                else printk(KERN_INFO "access: UDP header not found\n");
                
            }

    }
            
        else
            printk(KERN_INFO "access: IPv4 packet received (no hdr)\n");

}



static unsigned int hook_func(void *priv, struct sk_buff *skb, const struct nf_hook_state *state) {
    if(!skb) {
        return NF_ACCEPT;
    }
    printk(KERN_INFO "inside the hook function");
    if (skb->protocol == htons(ETH_P_IPV6)) {
        printk(KERN_INFO "access: IPv6 packet received\n");
        ipv6_handler(skb);
        // calling ipv6 handler function
    } else if (skb->protocol == htons(ETH_P_IP)) {
        // call ipv4 handler function
        printk(KERN_INFO "access: IPv4 packet received\n");
        ipv4_handler(skb);
    } 
    else if(skb->protocol == htons(ETH_P_ARP)) {
        printk(KERN_INFO "access: ARP packet received\n");

    } else {
        printk(KERN_INFO "access: Unknown packet type received\n");
    }
    return NF_ACCEPT;

}
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Advait");
MODULE_DESCRIPTION("A Netfilter packet monitoring module");
MODULE_VERSION("1.0");

static struct nf_hook_ops nfho;

static int __init access_init(void)
{
    int ret;
    nfho.hook = hook_func;
    nfho.pf = NFPROTO_INET;
    nfho.hooknum = NF_INET_PRE_ROUTING;
    nfho.priority = NF_IP_PRI_FIRST;

    ret = nf_register_net_hook(&init_net, &nfho);
    if (ret) {
        printk(KERN_ERR "access: failed to register netfilter hook: %d\n", ret);
        return ret;
    }

    printk(KERN_INFO "access: module loaded\n");
    return 0;
}

static void __exit access_exit(void)
{
    nf_unregister_net_hook(&init_net, &nfho);
    printk(KERN_INFO "access: module unloaded\n");
}

module_init(access_init);
module_exit(access_exit);

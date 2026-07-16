# Ip-pcket-accessing
This is a mini project which can access all the ip packets coming in the system

We have used the the netfilter module to access the incoming ip packets and to display their meta data inside the kernel itself.

# Running the code

Inside the kernel open the folder and type the following command

```bash
make
#to compile the c code
```

after compiling the the c code take the compiled .ko file and load it into the linux kernel so that the terminal knows that it has to access the ip packets
```bash
sudo insmod <filename>.ko
```

To check if the module is loaded in the terminal run:
```bash
lsmod | grep <filename>
```

To remove the module from the terminal:
```bash
sudo rmmod <filename>
```

To view the kernel logs, open a separte terminal window and run 
```bash
sudo dmesg -w
```

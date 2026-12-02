LATENS v0.9.5  -  a private-payments network (Mainnet Beta)
=================================================================
MAINNET BETA. This is the real network: LTNS has real value once you buy or
receive it. The software has NOT been independently audited yet -- only
spend what you can afford to lose, and payments are final (there is no
undo and no customer-service reversal).

You do NOT need to know anything about Tor, I2P or Yggdrasil. All three are
included in this folder and start and stop by themselves. Nothing is
installed on your computer; everything stays inside this folder.


JOINING (a friend sent you this, or you downloaded the wallet yourself)
------------------------------------------------------------------------
Don't have any LTNS yet? Get some at https://buy.latensnetwork.com/ (pay
with SOL) or on its P2P offer board, then come back here to receive it.

1. Unzip the whole folder anywhere (Desktop is fine). Keep the files together.
2. Start it:
     Windows : double-click  "Start Latens.bat"
               If Windows says "Windows protected your PC": click
               "More info", then "Run anyway" (the program is not signed).
     macOS   : right-click "Start Latens.command" > Open > Open
               (only the first time; after that a double-click works).
     Linux   : open a terminal in this folder and run  ./start-latens.sh
3. Wait about a minute while it connects and reaches the network. It
   tries I2P, Yggdrasil and Tor at the same time and uses whichever
   answers (usually Yggdrasil first, I2P can take a few minutes the
   very first time).
4. You get a menu:
     [1] Check balance   [2] Send coins   [3] Show my address
     [4] Network status  [q] Quit
   Give your address (option 3) to whoever is sending you coins, then
   check your balance. A payment shows up after the next block (~30 s).

Your wallet key is  latens-data/my.wallet . Back it up; whoever has that
file has your coins. Deleting the folder deletes your wallet.

If Tor is blocked where you are, it switches to Snowflake bridges
automatically. You can also put bridge lines from
https://bridges.torproject.org into  latens-data/bridges.txt .
If one network doesn't work, the others still do; [4] shows which.

Windows: I2P shows a small "i2pd" icon in the notification area while
Latens runs. Leave it alone; it closes when Latens closes.
Apple Silicon Macs: I2P needs Rosetta 2 (i2pd only publishes an Intel Mac
build). If macOS offers to install Rosetta, say yes; without it Latens
simply uses Yggdrasil and Tor.


HOSTING (the person who runs the network)
-----------------------------------------
The network only exists while at least one host node is running.
1. Put the  host-secrets  folder (sent separately, keep it private) into
   this folder, next to the program.
2. Double-click "Host Network" (.bat / .command / host-network.sh) and leave
   the window open. It prints the network's Tor, I2P and Yggdrasil
   addresses (they never change; the keys are in host-secrets/).
3. Send the coins: run "Start Latens" on the same computer. It opens the
   network treasury wallet, so [2] Send coins works right away.
4. To start a brand-new network of your own instead, delete host-secrets/
   and network/, run Host Network, answer "y", then give friends the new
   network/ folder (genesis.json + peers.txt).

Never run the same host-secrets on two computers at once: that is
double-signing, and the network jails the validator for it.


WHAT IS IN HERE
---------------
latens / latens.exe   the Latens program
tor*/                   the official Tor Expert Bundle 16.0.1 (torproject.org)
i2p/                    i2pd 3.0.0, the I2P router (i2pd.website)
yggdrasil/              yggstack 1.0.6, Yggdrasil without admin rights
                        (github.com/yggdrasil-network/yggstack)
network/                which network to join (public, safe to share)
latens-data/           created on first run: your wallet, chain cache, and
                        the Tor / I2P / Yggdrasil state

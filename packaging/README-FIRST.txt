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
3. Wait a minute or two while it connects. Your wallet talks to the
   network over I2P first and Tor second (both included). I2P can take
   a few minutes the very first time.
4. The wallet opens in your web browser (it runs on your own computer,
   not on a website): balance, send, receive and network status.
   Give your address (Receive) to whoever is sending you coins. A payment
   shows up after the next block (~30 s).
   New here? The "Get coins" tab has a free claim for the first 10,000
   wallets (5 LTNS, unlocked weekly over 28 days).

On the first start you choose: create a new wallet, or restore one.
A new wallet shows a 24-WORD RECOVERY PHRASE once. Write it on paper, in
order, and keep it offline. Those words can rebuild your wallet on any
computer (Start Latens again in an empty folder and choose "restore").
Whoever has the words has your coins; nobody can recover them for you.

Your wallet key file is  latens-data/my.wallet . Wallets made before
v0.9.8 have no recovery phrase: back that file up; whoever has it has
your coins. Deleting the folder deletes the wallet file.

UPDATES: when a new version is out, the wallet shows "Update" at the top. It
asks the same network nodes it already uses (over I2P and Tor), never a
website, and only accepts a program signed with the Latens release key.
Nothing is downloaded or changed until you press the button. Your wallet file
is not touched, and the old program is kept as latens.old. To stop it from
checking by itself, make an empty file  latens-data/no-update-check .

If Tor is blocked where you are, it switches to Snowflake bridges
automatically. You can also put bridge lines from
https://bridges.torproject.org into  latens-data/bridges.txt .
If one network doesn't work, the other still does; Network status shows which.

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

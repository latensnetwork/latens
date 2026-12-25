LATENS  -  a private-payments network (Mainnet Beta)  -  Windows package
=================================================================
MAINNET BETA. This is the real network: LTNS has real value once you buy or
receive it. The software has NOT been independently audited yet -- only
spend what you can afford to lose, and payments are final (there is no
undo and no customer-service reversal).

You do NOT need to know anything about Tor. It is included in this folder and
starts and stops by itself. Nothing is installed on your computer;
everything stays inside this folder.

This Windows package connects over Tor only. The macOS and Linux downloads
also use I2P; the Windows one leaves it out because Windows antivirus
programs flag the I2P program. Payments and your wallet work the same.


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
   network over Tor (included). Tor can take a minute the very first time.
   You may see "[i2p] not available: not included in this package". That is
   expected on Windows; ignore it.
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
is not touched, and the old program is kept as latens.exe.old. To stop it from
checking by itself, make an empty file  latens-data/no-update-check .

If Tor is blocked where you are, it switches to Snowflake bridges
automatically. You can also put bridge lines from
https://bridges.torproject.org into  latens-data/bridges.txt .
Network status in the wallet shows whether you are connected.


HOSTING
-------
Running a network host node needs I2P, which is not in this Windows package.
Hosting is done from the macOS or Linux download (it also needs Yggdrasil).


WHAT IS IN HERE
---------------
latens / latens.exe   the Latens program
tor*/                   the official Tor Expert Bundle 16.0.1 (torproject.org)
network/                which network to join (public, safe to share)
latens-data/           created on first run: your wallet, chain cache, and
                        the Tor state

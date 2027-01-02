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


CHECK YOUR DOWNLOAD FIRST (two minutes, before you start anything)
------------------------------------------------------------------------
This makes sure that the zip you got is the one that was published, and that
nobody swapped it on the way.

1. Only download from  https://github.com/latensnetwork/latens/releases . If a
   friend sent you the zip, check it the same way.
2. On that page, open  SHA256SUMS.txt . It has one line per zip: a long code,
   then the name of the zip.
3. Work out the code of the zip you have. Open the folder where the zip is
   (not this one), click the address bar at the top, type  cmd  and press
   Enter. In the black window type this, with the name of your zip:
     certutil -hashfile Latens-vX.Y.Z-windows-x64.zip SHA256
4. Compare the two codes. They must be exactly the same, from the first
   character to the last. If they differ, delete the zip and this folder, do
   not start anything, and tell support@latensnetwork.com .

Want to go further? docs/VERIFY.md on the same site shows how to check the
signature on that list, and GitHub's own record of how the zip was built.
Nobody from Latens will ever ask for your 24 words or your wallet file.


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
   wallets (5 LTNS, unlocked weekly over 28 days). The claim goes through
   Tor, so the website sees your address but not your internet connection.

ADDRESSES: always copy and paste an address, never type it. The normal form
(128 letters and numbers) has no typo protection. The Receive tab also has a
protected form that starts with  ltnsm : newer wallets refuse it if a
character is wrong.

On the first start you choose: create a new wallet, or restore one.
A new wallet shows a 24-WORD RECOVERY PHRASE once. Write it on paper, in
order, and keep it offline. Those words can rebuild your wallet on any
computer (Start Latens again in an empty folder and choose "restore").
Whoever has the words has your coins; nobody can recover them for you.

Your wallet key file is  latens-data/my.wallet . Wallets made before
v0.9.8 have no recovery phrase: back that file up; whoever has it has
your coins. Deleting the folder deletes the wallet file.
Give it a passphrase when Latens asks. Older versions then left a second,
UNPROTECTED copy next to it:  latens-data/my.wallet.plain-backup . If you
have one, Latens says so at the start and offers to delete it. It checks
first that your passphrase opens the protected file with the same key.
Deleting a file does not guarantee that it is gone (SSDs and backups can
keep it). If someone else could have a copy, make a new wallet and send your
coins to it.

COMING FROM AN OLDER LATENS FOLDER (updating by hand)
1. Quit Latens. Unzip the new version, but do not start it yet.
2. Copy the  latens-data  folder from the old folder into the new one. If the
   new one already has a  latens-data  with a wallet in it, stop: replacing it
   can lose that wallet.
3. Start the new version. Check your address and balance, and let it delete
   the unprotected copy if it offers to.
4. Only then delete the old folder. It still has your wallet file in it.
(Copy first, delete later: a move that stops halfway can lose the wallet.)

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
tor*/                   the official Tor Expert Bundle 16.0.4 (torproject.org)
network/                which network to join (public, safe to share)
latens-data/           created on first run: your wallet, chain cache, and
                        the Tor state


Developed by Ghost 👻

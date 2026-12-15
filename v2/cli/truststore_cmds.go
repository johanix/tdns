/*
 */
package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
	"github.com/ryanuber/columnize"
	"github.com/spf13/cobra"
)

var childSig0Src string

// NewTruststoreCmd returns a fresh "truststore" command tree bound to
// the given role. The nested sig0 subtree and its children/flags are
// built inline so every attachment point gets unique *cobra.Command
// instances.
func NewTruststoreCmd(role string) *cobra.Command {
	c := &cobra.Command{
		Use:   "truststore",
		Short: "Prefix command to access different features of the truststore",
		Long: `The truststore is where SIG(0) public keys for child zones are kept.
The CLI contains functions for listing trusted SIG(0) keys, adding and
deleting child keys as well as changing the trust state of individual keys.`,
	}
	c.AddCommand(newTruststoreSig0Cmd(role))
	return c
}

func newTruststoreSig0Cmd(role string) *cobra.Command {
	c := &cobra.Command{
		Use:   "sig0",
		Short: "Prefix command, only usable via sub-commands",
	}
	c.PersistentFlags().StringVarP(&tdns.Globals.Zonename, "child", "c", "", "Name of child SIG(0) key")

	add := &cobra.Command{
		Use:   "add",
		Short: "Add a new SIG(0) public key to the truststore",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("src", "child")
			sig0TrustMgmt(role, "add")
		},
	}
	add.PersistentFlags().StringVarP(&childSig0Src, "src", "s", "", "Source for SIG(0) public key, a file name or 'dns'")

	del := &cobra.Command{
		Use:   "delete",
		Short: "Delete a SIG(0) public key from the truststore",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("child")
			sig0TrustMgmt(role, "delete")
		},
	}
	del.Flags().IntVarP(&keyid, "keyid", "", 0, "Key ID of key to delete")

	list := &cobra.Command{
		Use:   "list",
		Short: "List all child SIG(0) public key in the keystore",
		Run: func(cmd *cobra.Command, args []string) {
			sig0TrustMgmt(role, "list")
		},
	}

	trust := &cobra.Command{
		Use:   "trust",
		Short: "Declare a child SIG(0) public key in the keystore as trusted",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("keyid", "child")
			sig0TrustMgmt(role, "trust")
		},
	}
	trust.PersistentFlags().IntVarP(&keyid, "keyid", "", 0, "Keyid of child SIG(0) key to change trust for")

	untrust := &cobra.Command{
		Use:   "untrust",
		Short: "Declare a child SIG(0) public key in the keystore as untrusted",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("keyid", "child")
			sig0TrustMgmt(role, "untrust")
		},
	}
	untrust.PersistentFlags().IntVarP(&keyid, "keyid", "", 0, "Keyid of child SIG(0) key to change trust for")

	revalidate := &cobra.Command{
		Use:   "revalidate",
		Short: "Verify a child SIG(0) key that is not trusted again, now",
		Long: `Run the verification a child's re-bootstrap starts, at once: look for the
child's KEY where the delegation policy says to (at the apex, at the signal
names of its nameservers) and trust it if it is found and validates. Clears a
recorded validation failure first.

For a key whose verification failed and whose publication has since been fixed.
A child's own re-bootstrap is refused for a while after a verification ends;
this is not. Unlike "trust", which trusts a key without looking at it, this
trusts it only if the verification accepts it.`,
		Run: func(cmd *cobra.Command, args []string) {
			// Not PrepArgs("keyid"), which reads 0 as "not given": 0 is a key
			// tag like any other.
			if err := requireKeyidFlag(cmd); err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}
			PrepArgs("child")
			sig0TrustMgmt(role, "revalidate")
		},
	}
	revalidate.Flags().IntVarP(&keyid, "keyid", "", 0, "Keyid of the child SIG(0) key to verify again")

	tombstone := &cobra.Command{
		Use:   "tombstone",
		Short: "List or clear the child SIG(0) keys their children have retired",
		Long: `A child SIG(0) key that the child's own trusted UPDATE deletes is kept as a
tombstone, and the same key is refused if anything tries to add it again: a
self-signed upload, a key found in DNS, an operator's add. A new key is not
affected, even one with the same keyid. Tombstones do not expire; "clear"
removes them deliberately, by the child's name and keyid (every tombstone of
that child with that keyid), after which the key can be added like any new key.`,
	}
	tsList := &cobra.Command{
		Use:   "list",
		Short: "List the tombstoned child SIG(0) keys",
		Run: func(cmd *cobra.Command, args []string) {
			sig0TombstoneMgmt(role, "tombstone-list")
		},
	}
	tsClear := &cobra.Command{
		Use:   "clear",
		Short: "Clear the tombstones of a child's SIG(0) keyid, so that the key can be added again",
		Run: func(cmd *cobra.Command, args []string) {
			// Not PrepArgs("keyid"), which reads 0 as "not given": 0 is a key
			// tag like any other.
			if !cmd.Flags().Changed("keyid") {
				fmt.Printf("Error: key id not specified using --keyid flag\n")
				os.Exit(1)
			}
			PrepArgs("child")
			sig0TombstoneMgmt(role, "tombstone-clear")
		},
	}
	tsClear.Flags().IntVarP(&keyid, "keyid", "", 0, "Keyid of the tombstoned child SIG(0) key")
	tombstone.AddCommand(tsList, tsClear)

	c.AddCommand(add, del, list, trust, untrust, revalidate, tombstone)
	return c
}

// requireKeyidFlag checks that --keyid was given, whatever its value, and that
// it is a key tag: 0 to 65535. The flag's value is in keyid.
func requireKeyidFlag(cmd *cobra.Command) error {
	if !cmd.Flags().Changed("keyid") {
		return errors.New("key id not specified using --keyid flag")
	}
	if keyid < 0 || keyid > math.MaxUint16 {
		return fmt.Errorf("key id %d is out of range (0-%d)", keyid, math.MaxUint16)
	}
	return nil
}

func sig0TombstoneMgmt(role, subcommand string) {
	api, err := GetApiClient(role, true)
	if err != nil {
		fmt.Printf("Error creating API client: %v\n", err)
		os.Exit(1)
	}

	tr, err := SendTruststore(api, tdns.TruststorePost{
		Command:    "child-sig0-mgmt",
		SubCommand: subcommand,
		Keyname:    tdns.Globals.Zonename,
		Keyid:      keyid,
	})
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	if subcommand == "tombstone-list" {
		if len(tr.Sig0Tombstones) == 0 {
			fmt.Printf("No tombstoned child SIG(0) keys\n")
			return
		}
		var out []string
		if tdns.Globals.ShowHeaders {
			out = append(out, "Signer|KeyID|Algorithm|Deleted|Source|Record")
		}
		for _, ts := range tr.Sig0Tombstones {
			out = append(out, fmt.Sprintf("%s|%d|%s|%s|%s|%.55s...",
				ts.Name, ts.Keyid, dns.AlgorithmToString[ts.Algorithm], ts.DeletedAt, ts.Source, ts.KeyRR))
		}
		fmt.Printf("%s\n", columnize.SimpleFormat(out))
		return
	}
	fmt.Printf("%s\n", tr.Msg)
}

func sig0TrustMgmt(role, subcommand string) {
	api, err := GetApiClient(role, true)
	if err != nil {
		fmt.Printf("Error creating API client: %v\n", err)
		os.Exit(1)
	}

	tr, err := SendTruststore(api, tdns.TruststorePost{
		Command:    "child-sig0-mgmt",
		SubCommand: "list",
	})

	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	tsp := tdns.TruststorePost{
		Command:    "child-sig0-mgmt",
		SubCommand: subcommand,
		Keyname:    tdns.Globals.Zonename,
		Keyid:      keyid,
	}
	if subcommand == "list" {
		var out, tmplist []string
		if tdns.Globals.ShowHeaders {
			out = append(out, "Signer|KeyID|Validated|Trusted|Method|Failed|Source|Record")
		}
		if len(tr.ChildSig0keys) > 0 {
			// fmt.Printf("Known child SIG(0) keys:\n")
			for k, v := range tr.ChildSig0keys {
				tmp := strings.Split(k, "::")
				keyid, _ := strconv.Atoi(tmp[1])
				failed := "-"
				if v.ValidationFailed {
					// The parent's automatic verification gave up; the reason
					// is what the child operator needs.
					failed = "FAILED: " + v.ValidationError
				}
				// How the key came to be trusted: at-apex, via-ns, unsigned,
				// manual, rollover, file or keystore; "-" while it is not, or
				// when it was trusted before the method was recorded.
				method := v.Method
				if method == "" {
					method = "-"
				}
				tmplist = append(tmplist, fmt.Sprintf("%s|%d|%v|%v|%s|%s|%s|%.40s...\n",
					tmp[0], keyid, v.Validated, v.Trusted, method, failed, v.Source, v.Keystr))
			}
			sort.Strings(tmplist)
			out = append(out, tmplist...)
			fmt.Printf("%s\n", columnize.SimpleFormat(out))
		}

		return
	}

	if subcommand == "add" {
		mapkey := fmt.Sprintf("%s::%d", tdns.Globals.Zonename, keyid)
		if _, ok := tr.ChildSig0keys[mapkey]; ok {
			fmt.Printf("Error: key with name %s and keyid %d is already known.\n", tdns.Globals.Zonename, keyid)
			os.Exit(1)
		}
		if strings.ToLower(childSig0Src) != "dns" {
			keyrr, ktype, _, err := tdns.ReadPubKey(childSig0Src)
			if err != nil {
				fmt.Printf("Error reading SIG(0) public keyfile %s: %v\n", childSig0Src, err)
				os.Exit(1)
			}
			if ktype != dns.TypeKEY {
				fmt.Printf("Error: keyfile %s is not a KEY RR\n", childSig0Src)
				os.Exit(1)
			}
			if !core.EqualNames(keyrr.Header().Name, tdns.Globals.Zonename) {
				fmt.Printf("Error: key %s does not match zone name %s\n", keyrr.Header().Name, tdns.Globals.Zonename)
				os.Exit(1)
			}
			tsp.Keyname = keyrr.Header().Name
			tsp.Keyid = int(keyrr.(*dns.KEY).KeyTag())
			tsp.KeyRR = keyrr.String()
			tsp.Src = "file"
		} else {
			tsp.Src = "dns"
		}
	}

	if subcommand == "delete" {
		tsp.Keyid = keyid
		tsp.Keyname = tdns.Globals.Zonename
	}

	if subcommand == "trust" || subcommand == "untrust" || subcommand == "revalidate" {
		mapkey := fmt.Sprintf("%s::%d", tdns.Globals.Zonename, keyid)
		if _, ok := tr.ChildSig0keys[mapkey]; !ok {
			fmt.Printf("Error: no key with name %s and keyid %d is known.\n", tdns.Globals.Zonename, keyid)
			os.Exit(1)
		}
	}

	tr, err = SendTruststore(api, tsp)

	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	if tr.Error {
		fmt.Printf("Error: %s\n", tr.ErrorMsg)
	} else {
		fmt.Printf("%s\n", tr.Msg)
	}
}

func SendTruststore(api *tdns.ApiClient, data tdns.TruststorePost) (tdns.TruststoreResponse, error) {

	var tr tdns.TruststoreResponse

	bytebuf := new(bytes.Buffer)
	json.NewEncoder(bytebuf).Encode(data)

	status, buf, err := api.Post("/truststore", bytebuf.Bytes())
	if err != nil {
		log.Println("Error from Api Post:", err)
		return tr, fmt.Errorf("error from api post: %v", err)
	}
	if tdns.Globals.Verbose {
		fmt.Printf("Status: %d\n", status)
	}

	err = json.Unmarshal(buf, &tr)
	if err != nil {
		return tr, fmt.Errorf("error from unmarshal: %v", err)
	}

	if tr.Error {
		return tr, fmt.Errorf("error from %s: %s", tr.AppName, tr.ErrorMsg)
	}

	return tr, nil
}

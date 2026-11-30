def source_main(argv):
    if len(argv) not in (3,4):
        raise SourceError(31)
    mode,panel=argv[1:3]
    sites=records(panel)
    if mode=='inventory' and len(argv)==3:
        packet=json.dumps([public_site(s) for s in sites],ensure_ascii=True,separators=(',',':')).encode()
        if len(packet)>1024*1024:
            raise SourceError(34)
        sys.stdout.buffer.write(packet)
        return
    if mode!='export' or len(argv)!=4 or not domain_name(argv[3]):
        raise SourceError(35)
    chosen=next((site for site in sites if site['domain']==argv[3]),None)
    if not chosen or chosen['blockers']:
        raise SourceError(35)
    # Run policy and permission checks before transmitting any website data.
    if chosen['runtime']!='static':
        visit_tree(chosen['path'],chosen['runtime'])
    metadata(public_site(chosen))
    size, original=stream_files(chosen)
    if chosen['databases']:
        stream_database(chosen,panel,MAX_BYTES-size)
    # Check the complete filesystem again after the logical SQL snapshot.
    # A changed file, membership or directory aborts before publication.
    if original!=visit_tree(chosen['path'],chosen['runtime'])[0] or chosen not in records(panel):
        raise SourceError(32)


if __name__ == '__main__':
    try:
        source_main(sys.argv)
    except SourceError as failure:
        sys.exit(failure.code)
    except (OSError, ValueError, UnicodeError, sqlite3.Error, subprocess.SubprocessError, tarfile.TarError, KeyError, TypeError, configparser.Error):
        sys.exit(31)

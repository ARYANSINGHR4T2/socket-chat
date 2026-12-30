import {DatabaseSync} from 'node:sqlite'
import {readFileSync,readdirSync} from 'node:fs'
// Test adapter for the same SQL statements and migration used by D1.
export function localDB(){
  const sqlite=new DatabaseSync(':memory:')
  const dir=new URL('../drizzle/',import.meta.url)
  for(const file of readdirSync(dir).filter(f=>f.endsWith('.sql')).sort()){
    sqlite.exec(readFileSync(new URL(file,dir),'utf8'))
  }
  return {sqlite,prepare(sql){
    const stmt=sqlite.prepare(sql)
    return {bind(...args){
      return {first(){return stmt.get(...args)??null},run(){return {meta:stmt.run(...args)}}}
    }}
  },batch(statements){
    sqlite.exec('BEGIN')
    try{
      const rows=statements.map(q=>q.run())
      sqlite.exec('COMMIT')
      return rows
    }catch(err){sqlite.exec('ROLLBACK');throw err}
  }}
}

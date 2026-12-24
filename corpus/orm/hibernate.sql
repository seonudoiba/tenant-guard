-- Hibernate 6 (Spring Data JPA) with the MySQL dialect, as show-sql prints them.
select o1_0.id,o1_0.customer_id,o1_0.status,o1_0.tenant_id,o1_0.total from orders o1_0 where o1_0.id=?;
select o1_0.id from orders o1_0 join customers c1_0 on c1_0.id=o1_0.customer_id where c1_0.vip=? order by o1_0.id limit ?,?;
select count(*) from orders o1_0 where o1_0.status=?;
select o1_0.id,o1_0.total from orders o1_0 where o1_0.id=? for update;
select l1_0.order_id,l1_0.id,l1_0.qty from order_lines l1_0 where l1_0.order_id=?;
select c1_0.id,c1_0.name from customers c1_0 where c1_0.id in (?,?,?);
insert into orders (customer_id,status,tenant_id,total) values (?,?,?,?);
insert into orders (customer_id,status,total) values (?,?,?);
update orders set customer_id=?,status=?,total=? where id=?;
delete from orders where id=?;
-- Connector/J connection setup.
/* mysql-connector-j-9.1.0 (Revision: 0a6a8b3f) */SELECT  @@session.auto_increment_increment AS auto_increment_increment, @@character_set_client AS character_set_client, @@character_set_connection AS character_set_connection, @@character_set_results AS character_set_results, @@character_set_server AS character_set_server, @@collation_server AS collation_server, @@collation_connection AS collation_connection, @@init_connect AS init_connect, @@interactive_timeout AS interactive_timeout, @@license AS license, @@lower_case_table_names AS lower_case_table_names, @@max_allowed_packet AS max_allowed_packet, @@net_write_timeout AS net_write_timeout, @@performance_schema AS performance_schema, @@sql_mode AS sql_mode, @@system_time_zone AS system_time_zone, @@time_zone AS time_zone, @@transaction_isolation AS transaction_isolation, @@wait_timeout AS wait_timeout;
SET character_set_results = NULL;
SET autocommit=1;
select @@session.transaction_read_only;
SHOW WARNINGS;
